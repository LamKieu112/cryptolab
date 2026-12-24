# Crypto Lab (TUI)

A terminal app for hands-on cryptography experiments across five tabs (toy sizes, for learning only):
`1 RSA`, `2 Diffie-Hellman`, `3 ECDH`, `4 Quantum`, and `5 Post-quantum`.

## Screenshots

![Crypto Lab - Dark theme](assets/dark.png)

![Crypto Lab - Light theme](assets/light.png)

## Quick Setup (Windows PowerShell)

Paste this once into your current PowerShell session to enable `cryptolab activate` (install or update from GitHub via shell) and `cryptolab open` (launch the TUI):

```powershell
function global:cryptolab {
    $venvPy = "$HOME\Downloads\venv\Scripts\python.exe"
    $venvExe = "$HOME\Downloads\venv\Scripts\cryptolab.exe"
    $repo = "https://github.com/LamKieu112/cryptolab.git"
    switch ($args[0]) {
        "activate" {
            if (!(Test-Path $venvPy)) { python -m venv "$HOME\Downloads\venv" }
            & $venvPy -m pip install "git+$repo#egg=cryptolab[quantum]"
        }
        "open" {
            & $venvExe
        }
        default {
            Write-Host "Usage: cryptolab activate | cryptolab open"
        }
    }
}
```

Then run:

```powershell
cryptolab activate   # Install or update from GitHub into venv
cryptolab open       # Launch the 5-tab TUI
```

## Manual Install (Clone Repo)

```powershell
git clone https://github.com/LamKieu112/cryptolab.git
cd cryptolab
python -m venv venv
.\venv\Scripts\python.exe -m pip install ".[quantum]"
.\venv\Scripts\cryptolab.exe
```

Leave out `[quantum]` to skip Qiskit (the Shor button will show an install hint instead). If `cryptolab.exe` does not launch, run `.\venv\Scripts\python.exe -m cryptolab`.

## Controls & Tabs

- `Tab` or mouse click on the tab bar: switch between `1 RSA`, `2 Diffie-Hellman`, `3 ECDH`, `4 Quantum`, and `5 Post-quantum`.
- Input fields start empty with placeholder hints; enter your own values and press `[ RUN ]` to inspect output in `DECODER OUTPUT`.
- `p` or `[ PAUSE ]`: open the pause dialog (`RESUME`, `SAVE & QUIT` to write `progress.json`, or `RESET`).
- `q`: quit immediately without overwriting `progress.json`.
