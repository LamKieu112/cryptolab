"""Experiment logic. Every function takes simple values and returns text for the TUI.
Toy sizes, for learning only."""
import os
import random
import time
import warnings
from fractions import Fraction
from functools import lru_cache
from math import gcd

import numpy as np
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import dh, padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sympy import nextprime, randprime

# cryptography warns that finite-field DH is deprecated; the warning would garble the TUI
warnings.filterwarnings("ignore", message=".*Diffie-Hellman over finite fields.*")


def _int(v, lo, hi, name):
    try:
        n = int(str(v).strip())
    except ValueError:
        raise ValueError(f"{name} must be a whole number") from None
    if not lo <= n <= hi:
        raise ValueError(f"{name} must be between {lo} and {hi}")
    return n


def _kdf(secret: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, None, b"crypto-lab").derive(secret)


def _seal(k, m):
    n = os.urandom(12)
    return n + AESGCM(k).encrypt(n, m, None)


def _unseal(k, blob):
    return AESGCM(k).decrypt(blob[:12], blob[12:], None)


# ------------------------------------------------------------------ 1. RSA
def _make_rsa(bits):
    while True:
        p, q = randprime(2**(bits - 1), 2**bits), randprime(2**(bits - 1), 2**bits)
        phi = (p - 1) * (q - 1)
        if p != q and gcd(65537, phi) == 1:
            return p * q, 65537, pow(65537, -1, phi)


def _rho(n):
    if n % 2 == 0:
        return 2
    while True:
        x = y = random.randrange(2, n)
        c, d = random.randrange(1, n), 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = gcd(abs(x - y), n)
        if d != n:
            return d


def rsa_break(bits):
    bits = _int(bits, 18, 40, "Bits per prime")
    n, e, d = _make_rsa(bits)
    t = time.perf_counter()
    p = _rho(n)
    q = n // p
    d2 = pow(e, -1, (p - 1) * (q - 1))
    dt = time.perf_counter() - t
    return (f"n = {n} ({n.bit_length()} bits), e = {e}\n"
            f"Eve factored n = {p} x {q} in {dt:.4f} s\n"
            f"Recovered private key matches: {d2 == d}")


def rsa_guess(msg, cands):
    try:
        raw = msg.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("Message must be ASCII") from None
    if not 1 <= len(raw) <= 4:
        raise ValueError("Message must be 1 to 4 characters")
    n, e, _ = _make_rsa(20)
    c = pow(int.from_bytes(raw, "big"), e, n)
    hit = next((g.strip() for g in cands.split(",")
                if pow(int.from_bytes(g.strip().encode(), "big"), e, n) == c), None)
    res = (f"Eve matched the plaintext without the private key: {hit!r}" if hit
           else "None of Eve's guesses matched.")
    return f"Intercepted ciphertext: {c}\n{res}\nPadding (OAEP) exists to stop this attack."


# ------------------------------------------------------------------ 2. Diffie-Hellman
@lru_cache(maxsize=1)
def _dh_group():
    nums = dh.generate_parameters(generator=2, key_size=1024).parameter_numbers()
    return nums.p, nums.g


def dh_stage1(k):
    k = _int(k, 4, 7, "Exponent k")
    p, g = nextprime(10**k), 2
    a, b = random.randrange(2, p - 1), random.randrange(2, p - 1)
    A, B = pow(g, a, p), pow(g, b, p)
    shared = pow(B, a, p)
    t = time.perf_counter()
    cur, x = 1, 0
    while cur != A:
        cur, x = cur * g % p, x + 1
    eve = pow(B, x, p)
    return (f"p = {p}, A = {A}, B = {B}\nShared secret = {shared}\n"
            f"Eve tried exponents one by one for {time.perf_counter() - t:.3f} s "
            f"and got the secret: {eve == shared}")


def dh_stage2(msg, mitm, find, repl):
    if not msg:
        raise ValueError("Message is empty")
    P, G = _dh_group()
    size = (P.bit_length() + 7) // 8
    key_of = lambda s: _kdf(s.to_bytes(size, "big"))
    rnd = lambda: int.from_bytes(os.urandom(32), "big") % (P - 3) + 2
    xa, xb = rnd(), rnd()
    A, B = pow(G, xa, P), pow(G, xb, P)
    if not mitm:
        ka, kb = key_of(pow(B, xa, P)), key_of(pow(A, xb, P))
        return (f"Alice and Bob share one key: {ka == kb}. Eve sees only public values.\n"
                f"Bob received: {_unseal(kb, _seal(ka, msg.encode())).decode()}")
    e1, e2 = rnd(), rnd()
    k_alice = key_of(pow(pow(G, e1, P), xa, P))
    k_eve_a = key_of(pow(A, e1, P))
    k_bob = key_of(pow(pow(G, e2, P), xb, P))
    k_eve_b = key_of(pow(B, e2, P))
    seen = _unseal(k_eve_a, _seal(k_alice, msg.encode()))
    forwarded = seen.replace(find.encode(), repl.encode()) if find else seen
    got = _unseal(k_bob, _seal(k_eve_b, forwarded))
    return (f"Alice's key equals Eve's key for that leg: {k_alice == k_eve_a}\n"
            f"Alice's key equals Bob's key: {k_alice == k_bob}\n"
            f"Eve read: {seen.decode()}\n"
            f"Bob received: {got.decode()}\n"
            "Authenticating the exchange (signatures or certificates) stops this attack.")


# ------------------------------------------------------------------ 3. ECDH
_p, _a, _b, _G = 103, 4, 4, (0, 2)  # y^2 = x^3 + 4x + 4 mod 103, G has prime order 113


def _ec_add(P, Q):
    if P is None: return Q
    if Q is None: return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % _p == 0: return None
    m = ((3 * x1 * x1 + _a) * pow(2 * y1, -1, _p) if P == Q
         else (y2 - y1) * pow(x2 - x1, -1, _p)) % _p
    x3 = (m * m - x1 - x2) % _p
    return (x3, (m * (x1 - x3) - y1) % _p)


def _ec_mul(k, P):
    R = None
    while k:
        if k & 1: R = _ec_add(R, P)
        P = _ec_add(P, P); k >>= 1
    return R


ORDER = next(k for k in range(1, 2 * _p + 2) if _ec_mul(k, _G) is None)


def ecdh_run(ka, kb):
    ka, kb = _int(ka, 1, ORDER - 1, "Alice's key"), _int(kb, 1, ORDER - 1, "Bob's key")
    A, B = _ec_mul(ka, _G), _ec_mul(kb, _G)
    S1, S2 = _ec_mul(ka, B), _ec_mul(kb, A)
    eve = next(k for k in range(1, ORDER) if _ec_mul(k, _G) == A)
    return (f"Curve y^2 = x^3 + {_a}x + {_b} (mod {_p}), G = {_G}, order of G = {ORDER}\n"
            f"A = {A}, B = {B}\nAlice's shared point = {S1}, Bob's = {S2}, match: {S1 == S2}\n"
            f"Eve recovers Alice's private key by trying every multiple of G: {eve}")


def x25519_run():
    x, y = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    s1, s2 = x.exchange(y.public_key()), y.exchange(x.public_key())
    return (f"Shared secrets match: {s1 == s2}\n"
            f"Public key {len(x.public_key().public_bytes_raw())} bytes, shared secret {len(s1)} bytes\n"
            "The toy curve only illustrates the operations. Curve25519 has a group of order about 2^252.")


# ------------------------------------------------------------------ 4. Quantum
def bb84_run(pct, n=20000):
    f = _int(pct, 0, 100, "Interception share") / 100
    rng = np.random.default_rng()
    bits, abase = rng.integers(0, 2, n), rng.integers(0, 2, n)
    hit, ebase = rng.random(n) < f, rng.integers(0, 2, n)
    ebits = np.where(ebase == abase, bits, rng.integers(0, 2, n))
    sent_bits, sent_base = np.where(hit, ebits, bits), np.where(hit, ebase, abase)
    bbase = rng.integers(0, 2, n)
    bob = np.where(bbase == sent_base, sent_bits, rng.integers(0, 2, n))
    keep = bbase == abase
    ka, kb = bits[keep], bob[keep]
    sample = rng.random(len(ka)) < 0.1
    err = float((ka[sample] != kb[sample]).mean())
    return (f"Key bits left after sifting and sampling: {int((~sample).sum())}\n"
            f"Error rate in the public sample: {err:.1%}\n"
            f"Verdict: {'Eve detected' if err > 0.05 else 'no alarm'}\n"
            "Expected error is about a quarter of the intercepted share. No channel noise is simulated.")


def shor_run():
    try:
        from qiskit import QuantumCircuit, transpile
        from qiskit_aer import AerSimulator
    except ImportError:
        return "Quantum libraries missing. Install them with: pip install \"cryptolab[quantum]\""
    N, A, T = 15, 7, 4

    def mul7():
        u = QuantumCircuit(4)
        u.swap(0, 1); u.swap(1, 2); u.swap(2, 3)
        for q in range(4): u.x(q)
        return u

    def power(k):
        u = QuantumCircuit(4)
        for _ in range(k): u.compose(mul7(), inplace=True)
        return u.to_gate(label=f"7^{k}").control()

    try:
        from qiskit.circuit.library import QFTGate
        iqft = QFTGate(T).inverse()
    except ImportError:  # Qiskit older than 2.1
        from qiskit.circuit.library import QFT
        iqft = QFT(T, inverse=True)
    qc = QuantumCircuit(T + 4, T)
    qc.h(range(T)); qc.x(T)
    for j in range(T):
        qc.append(power(2**j), [j] + list(range(T, T + 4)))
    qc.append(iqft, range(T)); qc.measure(range(T), range(T))
    sim = AerSimulator()
    counts = sim.run(transpile(qc, sim), shots=1024).result().get_counts()
    lines = [f"Shots per outcome: {dict(sorted(counts.items()))}"]
    for bits, c in sorted(counts.items(), key=lambda kv: -kv[1]):
        phase = int(bits, 2) / 2**T
        r = Fraction(phase).limit_denominator(N).denominator
        ok = pow(A, r, N) == 1
        lines.append(f"Outcome {bits} ({c} shots): phase {phase} -> r = {r}, "
                     + ("valid period" if ok else "rejected by the check 7^r mod 15 = 1"))
        if ok and r % 2 == 0:
            lines.append(f"15 = {gcd(A**(r // 2) - 1, N)} x {gcd(A**(r // 2) + 1, N)}")
            break
    lines.append("The circuit that multiplies by 7 mod 15 is wired for this single case.")
    return "\n".join(lines)


# ------------------------------------------------------------------ 5. Post-quantum
LWE_Q = 97


def lwe_new():
    """A one-equation toy puzzle (A, b, s) with b = A*s + e mod 97."""
    a, s = random.randrange(2, LWE_Q - 1), random.randrange(LWE_Q)  # A = 1 or -1 would be too easy
    return a, (a * s + random.choice((-1, 0, 1))) % LWE_Q, s


def lwe_check(guess, a, b, s):
    guess = _int(guess, 0, LWE_Q - 1, "Secret s")
    r = (b - a * guess + LWE_Q // 2) % LWE_Q - LWE_Q // 2  # centred: -48 to 48
    if abs(r) > 1:
        return f"LWE locked: (b - A*s) mod 97 = {r}, outside [-1, 1].\nTry another s."
    half = _kdf(f"lwe:{a},{b},{s}".encode()).hex()[:32]
    which = ("Your s is the one that built b." if guess == s else
             "Your s fits, but another one built b: one noisy equation has 3 answers.")
    return (f"LWE solved: (b - A*s) mod 97 = {r}, inside [-1, 1].\n"
            f"Toy secret half unlocked: {half}\n{which}\n"
            "Real ML-KEM hides a vector of k = 2, 3 or 4 polynomials of 256 coefficients "
            "(512, 768 or 1024 total, mod 3329) in a system of noisy equations. There are far too many candidates to try by hand.")


def pqc_run():
    try:
        from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
    except ImportError:
        return "kyber-py missing. Install it with: pip install kyber-py"
    rows = []
    for name, kem in [("ML-KEM-512", ML_KEM_512), ("ML-KEM-768", ML_KEM_768), ("ML-KEM-1024", ML_KEM_1024)]:
        ek, dk = kem.keygen()
        key, ct = kem.encaps(ek)
        rows.append((name, len(ek), len(ct), kem.decaps(dk, ct) == key))
    rk = rsa.generate_private_key(65537, 2048)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    rct = rk.public_key().encrypt(b"k" * 32, oaep)
    pub = rk.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    rows.append(("RSA-2048 (OAEP)", len(pub), len(rct), rk.decrypt(rct, oaep) == b"k" * 32))
    xa, xb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    rows.append(("X25519", 32, 32, xa.exchange(xb.public_key()) == xb.exchange(xa.public_key())))
    out = [f"{'Scheme':<18}{'Public key':>12}{'Ciphertext':>12}{'Agree':>8}"]
    out += [f"{n:<18}{pk:>12}{ct:>12}{str(ok):>8}" for n, pk, ct, ok in rows]
    ek, dk = ML_KEM_768.keygen()
    k_srv, ct = ML_KEM_768.encaps(ek)
    key_srv = _kdf(xb.exchange(xa.public_key()) + k_srv)
    key_cli = _kdf(xa.exchange(xb.public_key()) + ML_KEM_768.decaps(dk, ct))
    out.append(f"\nHybrid X25519 + ML-KEM-768: same 256-bit key on both sides: {key_cli == key_srv} "
               f"({key_cli.hex()[:16]}...)\nClient sends {32 + len(ek)} bytes, server {32 + len(ct)} bytes, "
               "against 32 and 32 for X25519 alone.\nSizes in bytes. kyber-py is for learning only.")
    return "\n".join(out)
