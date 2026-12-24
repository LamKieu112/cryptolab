import asyncio
import json
import queue
import threading
from pathlib import Path

from rich.style import Style
from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.widgets import Button, Footer, Input, Label, RichLog, Switch, TabbedContent, TabPane

from . import core

# button id -> (output log id, function, ids of the input widgets passed as arguments)
ACTIONS = {
    "rsa_go": ("rsa_out", core.rsa_break, ["rsa_bits"]),
    "rsa_guess": ("rsa_out", core.rsa_guess, ["rsa_msg", "rsa_cands"]),
    "dh_go1": ("dh_out", core.dh_stage1, ["dh_k"]),
    "dh_go2": ("dh_out", core.dh_stage2, ["dh_msg", "dh_mitm", "dh_find", "dh_repl"]),
    "ec_go": ("ec_out", core.ecdh_run, ["ec_a", "ec_b"]),
    "x_go": ("ec_out", core.x25519_run, []),
    "bb_go": ("q_out", core.bb84_run, ["bb_pct"]),
    "shor_go": ("q_out", core.shor_run, []),
    "pq_go": ("pq_out", core.pqc_run, []),
    "lwe_go": ("pq_out", core.lwe_check, ["lwe_s"]),  # _run adds the current puzzle
}

RETRO = Theme(
    name="cryptolab-retro", dark=True,
    primary="#e0b040", secondary="#2ee6c5", accent="#2ee6c5",  # gold, teal
    warning="#e0b040", success="#2ee6c5", error="#ff3d9a",     # magenta
    foreground="#e8e3ff", background="#120f24", surface="#1b1736", panel="#1b1736",
)

# C R Y P T O   L A B, 3 rows of half blocks
BANNER = """\
█▀▀▀ █▀▀█ █  █ █▀▀█ ▀██▀ █▀▀█   █    █▀▀█ █▀▀▄
█    █▀█▀ ▀██▀ █▀▀▀  ██  █  █   █    █▀▀█ █▀▀▄
▀▀▀▀ ▀  ▀  ▀▀  ▀     ▀▀  ▀▀▀▀   ▀▀▀▀ ▀  ▀ ▀▀▀ """

# input id -> name used when asking the user to fill it in
FIELDS = {"rsa_bits": "bits per prime", "rsa_msg": "secret message", "rsa_cands": "Eve's guesses",
          "dh_k": "exponent k", "dh_msg": "Alice's message", "dh_find": "Eve replaces", "dh_repl": "with",
          "ec_a": "Alice's private key", "ec_b": "Bob's private key", "bb_pct": "share Eve intercepts",
          "lwe_s": "secret s"}

# line prefixes of core's output: Eve won / something failed
ALERTS = ("Eve factored", "Recovered private key matches: True", "Eve matched", "Eve tried",
          "Alice's key equals Eve's", "Alice's key equals Bob's key: False", "Eve read:",
          "Eve recovers", "Verdict: Eve detected", "15 = ", "Error:",
          "Quantum libraries missing", "kyber-py missing")
# line prefixes that mean the exchange held
SAFE = ("None of Eve's", "Alice and Bob share one key: True", "Alice's shared point",
        "Shared secrets match: True", "Hybrid X25519", "LWE solved")


# tab id -> MISSION BRIEF, each line at most 74 characters so it fits 80 columns
BRIEFS = {
    "rsa": "Alice publishes an RSA key; Eve wants the private key or the message.\n"
           "Goal: factor a toy n, then guess a message sent without padding.\n"
           "Reality: RSA-2048 needs GNFS, the best classical method: still infeasible.",
    "dh": "Alice and Bob agree on a key in public; Eve listens or sits in between.\n"
          "Goal: brute-force a small prime, then run a man-in-the-middle attack.\n"
          "Reality: DH without authentication is open to MITM, at any key size.",
    "ec": "Alice and Bob swap curve points; Eve sees them and wants a private key.\n"
          "Goal: do ECDH on a tiny curve, then compare with real X25519.\n"
          "Reality: the toy curve is not Curve25519 and only shows the idea.",
    "q": "Alice sends Bob key bits (BB84); Eve intercepts. Shor attacks factoring.\n"
         "Goal: spot Eve from the error rate; factor 15 on a simulator.\n"
         "Reality: expected BB84 error is about 25% x the share Eve intercepts.",
    "pq": "Alice and Bob prepare for an Eve who has a large quantum computer.\n"
          "Goal: solve the LWE PUZZLE, run ML-KEM/hybrid, and compare byte sizes.\n"
          "Reality: the table only compares byte sizes with RSA-2048 and X25519.",
}

# button id -> meaning of a normal result
NOTES = {
    "rsa_go": "Toy primes fall to Pollard's rho; 2048-bit keys do not.",
    "rsa_guess": "Unpadded RSA lets Eve test guesses. Use OAEP.",
    "dh_go1": "A tiny prime allows brute force; real groups use 2048+ bits.",
    "dh_go2": "A passive Eve learns too little; an active one needs authentication.",
    "ec_go": "Only 112 keys to try here; X25519's group is about 2^252.",
    "x_go": "Matching secrets do not prove who is on the other side.",
    "bb_go": "No alarm is not proof: a small interception can stay under 5%.",
    "shor_go": "This N=15 circuit is hand-wired, far from breaking RSA-2048.",
    "pq_go": "Sizes say nothing about speed or security strength.",
    "lwe_go": "The noise e is what stops plain equation solving.",
}


def note_for(button_id: str, text: str) -> str:
    if text.startswith(("Error:", "Quantum libraries missing", "kyber-py missing")):
        return "Fix the input or installation, then run again."
    if "Eve read:" in text:
        return "Without authentication Eve can read and change messages."
    if "Verdict: Eve detected" in text:
        return "The raised error rate gives Eve away, so drop this key."
    return NOTES[button_id]


def compact_table(text: str) -> str:
    """Narrow core's 50-column size table so it fits the output column."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if line.startswith(("Scheme", "ML-KEM-", "RSA-2048", "X25519")):
            head = line.startswith("Scheme")
            name, pk, ct, ok = ("Scheme", "PubKey", "Cipher", "Agree") if head else line.rsplit(maxsplit=3)
            lines[i] = f"{name:<15}{pk:>7}{ct:>7}{ok:>6}"
    return "\n".join(lines)


def render_log(text: str, button_id: str, styles: dict) -> Text:
    """Prompt and colour core's plain text, then add one status line.

    shortcut: matches core.py's wording, update the prefixes if those messages change.
    """
    out, alert, safe = Text(), False, False
    mitm = "Eve read:" in text
    for line in text.split("\n"):
        bad = line.startswith(ALERTS) or (mitm and line.startswith("Bob received:"))
        good = not bad and (line.startswith(SAFE) or line.startswith("Bob received:"))
        if "match: False" in line or "same 256-bit key on both sides: False" in line:
            bad, good = True, False
        alert, safe = alert or bad, safe or good
        out.append("> ", style=styles["prompt"])
        out.append(line + "\n", style=styles["alert" if bad else "safe" if good else "plain"])

    if text.startswith(("Error:", "Quantum libraries missing", "kyber-py missing")):
        status, kind = "!! MACHINE FAULT", "alert"
    elif "Verdict: Eve detected" in text:
        status, kind = "!! INTRUDER DETECTED", "alert"
    elif text.startswith("LWE solved"):
        status, kind = "OK UNLOCKED", "safe"
    elif text.startswith("LWE locked"):
        status, kind = "?? LOCKED", "prompt"
    elif "Verdict: no alarm" in text:
        # a small interception share can slip under the threshold, so never call this secure
        status, kind = "?? NO ALARM", "prompt"
    elif alert:
        status, kind = "!! COMPROMISED", "alert"
    elif safe:
        status, kind = "OK SECURE", "safe"
    else:
        status, kind = "-- DONE", "prompt"
    out.append(f"> [ {status} ]\n", style=styles[kind] + Style(bold=True))
    out.append("> NOTE: ", style=styles["prompt"])
    out.append(note_for(button_id, text), style=styles["plain"])
    return out


SAVE = Path("progress.json")  # in the folder cryptolab is started from
TABS = {"rsa": "1 RSA", "dh": "2 Diffie-Hellman", "ec": "3 ECDH", "q": "4 Quantum", "pq": "5 Post-quantum"}


def read_save() -> dict | None:
    """The saved session, None if there is none. ValueError if the file is not a usable save."""
    try:
        data = json.loads(SAVE.read_text(encoding="utf-8"))
        assert data["app"] == "cryptolab" and data["tab"] in TABS
        assert isinstance(data["inputs"], dict)
        lwe = data.get("lwe", [2, 0, 0])  # saves from before the puzzle have none
        assert len(lwe) == 3 and all(type(n) is int and 0 <= n < core.LWE_Q for n in lwe)
        for out_id, entry in data["logs"].items():
            assert ACTIONS[entry["button"]][0] == out_id and isinstance(entry["text"], str)
    except FileNotFoundError:
        return None
    except (OSError, AssertionError, KeyError, TypeError, AttributeError, ValueError) as e:
        raise ValueError(f"cannot read {SAVE}") from e
    return data


class Dialog(ModalScreen[str]):
    """A boxed question; dismisses with the id of the chosen button."""

    AUTO_FOCUS = "Button"
    BINDINGS = [("escape", "escape", "Resume")]

    def __init__(self, title: str, message: str, choices: dict[str, str]) -> None:
        super().__init__()
        self.title_, self.message, self.choices = title, message, choices

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog") as box:
            box.border_title = self.title_
            yield Label(self.message)
            for choice, label in self.choices.items():
                yield Button(f"\\[ {label} ]", id=choice)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(event.button.id)

    def action_escape(self) -> None:
        if "resume" in self.choices:
            self.dismiss("resume")


class DecoderLog(RichLog):
    KINDS = ("prompt", "alert", "safe", "plain")
    COMPONENT_CLASSES = {f"log--{kind}" for kind in KINDS}
    drawn_width = 0

    def on_resize(self, event) -> None:
        # wrap again after zoom, the Keys panel or a terminal resize
        if event.size.width and event.size.width != self.drawn_width:
            self.drawn_width = event.size.width
            self.call_after_refresh(self.app._redraw, self.id)

    def styles_for_log(self) -> dict:
        return {kind: self.get_component_rich_style(f"log--{kind}", partial=True) for kind in self.KINDS}


class LabTabs(TabbedContent):
    ALLOW_MAXIMIZE = False  # so Maximize zooms the focused panel, not the whole tab area


# One long-lived thread runs every calculation: Qiskit segfaults when Shor moves to a
# new thread. Daemon, so quitting never waits for it.
JOBS = queue.SimpleQueue()


def run_jobs() -> None:
    while True:
        JOBS.get()()


threading.Thread(target=run_jobs, daemon=True).start()


async def in_daemon_thread(fn, *args):
    """Like asyncio.to_thread, but quitting never waits for the calculation to finish."""
    loop = asyncio.get_running_loop()
    future = loop.create_future()

    def deliver(result, error):
        if not future.done():
            future.set_exception(error) if error else future.set_result(result)

    def work():
        try:
            outcome = fn(*args), None
        except Exception as e:
            outcome = None, e
        try:
            loop.call_soon_threadsafe(deliver, *outcome)
        except RuntimeError:
            pass  # the app has already closed

    JOBS.put(work)
    return await future


class CryptoLab(App):
    TITLE = "Crypto Lab"
    AUTO_FOCUS = "Tabs"  # start on the tab row, not on PAUSE
    SUB_TITLE = "toy sizes, for learning only"
    BINDINGS = [("q", "quit", "Quit"), ("p", "pause", "Pause")]
    CSS = """
    Screen { background: $background; color: $foreground; }
    #banner { margin: 0; width: 100%; text-align: center; color: $primary; }
    #tagline { margin: 0; width: 100%; text-align: center; color: $secondary; }
    TabbedContent, ContentSwitcher, TabPane { height: 1fr; }
    Tabs { background: $surface; }
    Tab { color: $foreground-muted; }
    Tabs Tab.-active { color: $primary; text-style: bold; }
    Tabs:focus Tab.-active { background: $primary; color: $background; }
    Underline > .underline--bar { color: $primary; background: $surface; }
    .controls { width: 36; background: $background; padding: 0 1; scrollbar-color: $primary; scrollbar-background: $surface; }
    Label { width: 100%; color: $secondary; margin-top: 1; }
    .brief { width: 100%; height: auto; margin: 0 1; padding: 0 1; color: $foreground;
              border: double $secondary; border-title-color: $primary; }
    .short #banner { display: none; }
    #lwe_puzzle { margin-top: 0; }  /* lets both buttons fit at 80x24 */
    #topbar { height: 1; }
    #topbar #tagline { width: 1fr; }
    #topbar #pause { width: 13; min-width: 13; height: 1; margin: 0; border: none; }
    #topbar #pause:focus { background: $primary; color: $background; border: none; }
    Dialog { align: center middle; background: $background 70%; }
    #dialog { width: 46; height: auto; padding: 0 2 1 2; background: $surface;
               border: double $primary; border-title-color: $secondary; }
    Input { width: 100%; height: 3; background: $surface; color: $foreground; border: heavy $foreground-muted; }
    Input:focus { border: double $secondary; background-tint: transparent; }
    Input.-invalid, Input.-invalid:focus { border: double $error; }
    Switch { background: $surface; border: heavy $foreground-muted; }
    Switch:focus { border: double $secondary; background-tint: transparent; }
    Switch.-on .switch--slider { color: $error; }
    Button { width: 100%; height: 3; margin: 1 0 0 0; background: $surface; color: $primary;
             border: heavy $primary; text-style: bold; }
    Button:hover { background: $primary; color: $background; border: heavy $primary; }
    Button:focus { background: $primary; color: $background; border: double $foreground; background-tint: transparent; }
    Button.-active { tint: $background 30%; border: double $foreground; }
    RichLog { width: 1fr; height: 1fr; background: $background-darken-1; color: $foreground; border: double $primary;
              border-title-color: $secondary; padding: 0 1;
              scrollbar-color: $primary; scrollbar-background: $surface; }
    DecoderLog > .log--prompt { color: $primary; text-style: bold; }
    DecoderLog > .log--alert { color: $error; }
    DecoderLog > .log--safe { color: $secondary; }
    DecoderLog > .log--plain { color: $foreground; }
    RichLog:focus { border: double $secondary; background-tint: transparent; }
    Footer { background: $surface; }
    FooterKey .footer-key--key { color: $primary; background: $surface; }
    FooterKey .footer-key--description { color: $foreground; background: $surface; }
    """

    async def on_event(self, event: events.Event) -> None:
        # q quits at once: caught here, before an input box or a dialog can swallow it
        if isinstance(event, events.Key) and event.key == "q" and not event.is_forwarded:
            self.exit()
            return
        await super().on_event(event)

    def compose(self) -> ComposeResult:
        yield Label(BANNER, id="banner")
        with Horizontal(id="topbar"):
            yield Label(">> DECIPHER MACHINE :: toy sizes, for learning only <<", id="tagline")
            yield Button("\\[ PAUSE ]", id="pause")
        with LabTabs(initial="rsa"):
            with TabPane("1 RSA", id="rsa"):
                yield self._brief("rsa")
                with Horizontal():
                    with VerticalScroll(classes="controls"):
                        yield Label("Bits per prime (18 to 40)")
                        yield Input(placeholder="e.g. 28", id="rsa_bits", type="integer", valid_empty=True)
                        yield Button("\\[ RUN ] CRACK KEY: POLLARD RHO", id="rsa_go")
                        yield Label("Secret message without padding (1 to 4 ASCII characters)")
                        yield Input(placeholder="e.g. yes", id="rsa_msg", max_length=4)
                        yield Label("Eve's guesses, comma separated")
                        yield Input(placeholder="e.g. no,maybe,yes", id="rsa_cands")
                        yield Button("\\[ RUN ] EVE GUESSES MESSAGE", id="rsa_guess")
                    yield self._log("rsa_out")
            with TabPane("2 Diffie-Hellman", id="dh"):
                yield self._brief("dh")
                with Horizontal():
                    with VerticalScroll(classes="controls"):
                        yield Label("Stage 1: prime p is about 10^k (k from 4 to 7)")
                        yield Input(placeholder="e.g. 6", id="dh_k", type="integer", valid_empty=True)
                        yield Button("\\[ RUN ] EXCHANGE + ATTACK", id="dh_go1")
                        yield Label("Stage 2: Alice's message")
                        yield Input(placeholder="e.g. Pay 100 USD to Bob", id="dh_msg")
                        yield Label("Eve in the middle?")
                        yield Switch(value=True, id="dh_mitm")
                        yield Label("Eve replaces")
                        yield Input(placeholder="e.g. 100", id="dh_find")
                        yield Label("with")
                        yield Input(placeholder="e.g. 999", id="dh_repl")
                        yield Button("\\[ RUN ] TRANSMIT MESSAGE", id="dh_go2")
                    yield self._log("dh_out")
            with TabPane("3 ECDH", id="ec"):
                yield self._brief("ec")
                with Horizontal():
                    with VerticalScroll(classes="controls"):
                        yield Label("Alice's private key (1 to 112)")
                        yield Input(placeholder="e.g. 37", id="ec_a", type="integer", valid_empty=True)
                        yield Label("Bob's private key (1 to 112)")
                        yield Input(placeholder="e.g. 71", id="ec_b", type="integer", valid_empty=True)
                        yield Button("\\[ RUN ] ECDH ON TOY CURVE", id="ec_go")
                        yield Button("\\[ RUN ] REAL X25519", id="x_go")
                    yield self._log("ec_out")
            with TabPane("4 Quantum", id="q"):
                yield self._brief("q")
                with Horizontal():
                    with VerticalScroll(classes="controls"):
                        yield Label("BB84: share of qubits Eve intercepts (0 to 100)")
                        yield Input(placeholder="e.g. 50", id="bb_pct", type="integer", valid_empty=True)
                        yield Button("\\[ RUN ] BB84", id="bb_go")
                        yield Button("\\[ RUN ] SHOR N=15 (SIMULATOR)", id="shor_go")
                    yield self._log("q_out")
            with TabPane("5 Post-quantum", id="pq"):
                yield self._brief("pq")
                with Horizontal():
                    with VerticalScroll(classes="controls"):
                        yield Label(id="lwe_puzzle")
                        yield Label("Your secret s (0 to 96)")
                        yield Input(placeholder="e.g. 12", id="lwe_s", type="integer", valid_empty=True)
                        yield Button("\\[ RUN ] CHECK SECRET s", id="lwe_go")
                        yield Button("\\[ RUN ] COMPARE KEM SIZES", id="pq_go")
                    yield self._log("pq_out")
        yield Footer()

    def _brief(self, tab_id: str) -> Label:
        brief = Label(BRIEFS[tab_id], classes="brief")
        brief.border_title = "MISSION BRIEF"
        return brief

    def on_resize(self, event) -> None:
        # on short terminals the banner gives its rows to the output panel
        self.screen_stack[0].set_class(event.size.height < 32, "short")

    def _log(self, log_id: str) -> RichLog:
        log = DecoderLog(id=log_id, wrap=True, min_width=1)
        log.border_title = "DECODER OUTPUT"
        return log

    def on_mount(self) -> None:
        self.main = self.screen  # query this, not whatever dialog is on top
        self.register_theme(RETRO)
        self.theme = RETRO.name
        self.theme_changed_signal.subscribe(self, lambda _: self.call_after_refresh(self._redraw))
        self.tab = "rsa"
        self.logs = {}  # log id -> {"button", "text"}, what gets saved
        self.runs = {}  # log id -> newest run, so a late result cannot undo RESET
        self.defaults = self._values()
        self.can_save = True
        self._set_puzzle(core.lwe_new())
        try:
            data = read_save()
        except ValueError as e:
            self.can_save = False  # never overwrite or delete a file we do not understand
            self.notify(f"{e}. Saving is off; move that file to turn it on.", severity="error", timeout=15)
            return
        if data:
            dialog = Dialog("CONTINUE SESSION?", f"Stopped at tab: {TABS[data['tab']]}",
                            {"continue": "CONTINUE", "new": "NEW GAME"})
            self.push_screen(dialog, lambda choice: self._restore(data) if choice == "continue" else self._delete())

    def _set_puzzle(self, puzzle) -> None:
        self.lwe = list(puzzle)  # A, b, s
        a, b, _ = self.lwe
        self.main.query_one("#lwe_puzzle", Label).update(
            f"LWE (q={core.LWE_Q}): A={a}, b={b}\nb = (A*s + e) mod q, e in {{-1,0,1}}")

    def _values(self) -> dict:
        return {w.id: w.value for kind in (Input, Switch) for w in self.main.query(kind)}

    def _set_values(self, values: dict) -> None:
        for kind, type_ in ((Input, str), (Switch, bool)):
            for widget in self.main.query(kind):
                if isinstance(values.get(widget.id), type_):
                    widget.value = values[widget.id]

    def _show(self, out_id: str, button_id: str, text: str) -> None:
        self.logs[out_id] = {"button": button_id, "text": text}
        log = self.main.query_one(f"#{out_id}", DecoderLog)
        log.clear()
        log.write(render_log(text, button_id, log.styles_for_log()))

    def _redraw(self, only: str | None = None) -> None:
        # a RichLog keeps the colours it was written with
        for out_id, entry in list(self.logs.items()):
            if only in (None, out_id):
                self._show(out_id, entry["button"], entry["text"])

    def _restore(self, data: dict) -> None:
        if "lwe" in data:
            self._set_puzzle(data["lwe"])
        self._set_values(data["inputs"])
        for out_id, entry in data["logs"].items():
            self._show(out_id, entry["button"], entry["text"])
        self.tab = data["tab"]
        self.main.query_one(TabbedContent).active = self.tab

    def _save(self) -> bool:
        if not self.can_save:
            return False
        data = {"app": "cryptolab", "tab": self.tab, "inputs": self._values(), "logs": self.logs,
                "lwe": self.lwe}
        tmp = SAVE.with_name(SAVE.name + ".tmp")
        try:
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            tmp.replace(SAVE)  # a crash mid-write leaves the old save intact
        except OSError as e:
            self.notify(f"Not saved: {e}", severity="error")
            return False
        return True

    def _delete(self) -> None:
        if not self.can_save:
            return
        try:
            SAVE.unlink(missing_ok=True)
        except OSError as e:
            self.notify(f"Could not delete {SAVE}: {e}", severity="error")

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        if event.pane.id != self.tab:  # skips the activation at startup and during restore
            self.tab = event.pane.id

    def action_pause(self) -> None:
        if not isinstance(self.screen, ModalScreen):
            dialog = Dialog("SESSION PAUSED", "Take a breath, agent.",
                            {"resume": "RESUME", "save": "SAVE & QUIT", "reset": "RESET"})
            self.push_screen(dialog, self._paused)

    def _paused(self, choice: str) -> None:
        if choice == "save":
            if self._save():
                self.exit()
            elif not self.can_save:
                self.notify("Saving is off, so the app stays open. Press q to quit.", severity="warning")
        elif choice == "reset":
            self._delete()
            pane = self.main.query_one(f"TabPane#{self.tab}")
            ids = {w.id for w in pane.query("Input, Switch")}
            self._set_values({k: v for k, v in self.defaults.items() if k in ids})
            out_id = f"{self.tab}_out"
            self.runs.pop(out_id, None)
            self.logs.pop(out_id, None)
            self.main.query_one(f"#{out_id}", RichLog).clear()
            if self.tab == "pq":
                self._set_puzzle(core.lwe_new())

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "pause":
            self.action_pause()
        else:
            self.run_worker(self._run(event.button.id), exclusive=False)

    async def _run(self, button_id: str) -> None:
        out_id, fn, input_ids = ACTIONS[button_id]
        log = self.main.query_one(f"#{out_id}", RichLog)
        values = {i: self.main.query_one(f"#{i}").value for i in input_ids}
        run = self.runs[out_id] = object()
        self.logs.pop(out_id, None)
        log.clear()
        # without Eve in the middle, her two replacement boxes are not used
        unused = () if values.get("dh_mitm", True) else ("dh_find", "dh_repl")
        missing = [FIELDS[i] for i, v in values.items() if i not in unused and not str(v).strip()]
        if missing:
            log.write(Text(f"> INPUT NEEDED: {', '.join(missing)}.\n> Type it in, then press [ RUN ] again.",
                           style="bold"))
            return
        log.write(Text("> DECRYPTING...", style="bold"))
        extra = self.lwe if button_id == "lwe_go" else ()
        try:
            text = await in_daemon_thread(fn, *values.values(), *extra)
        except Exception as e:  # show input errors in the log instead of crashing the TUI
            text = f"Error: {e}"
        if self.runs.get(out_id) is not run:
            return
        if button_id == "pq_go":
            text = compact_table(text)
        self._show(out_id, button_id, text)


def main() -> None:
    CryptoLab().run()


if __name__ == "__main__":
    main()