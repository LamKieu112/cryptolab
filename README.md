# Crypto Lab

A terminal app for hands-on experiments with RSA, Diffie-Hellman, ECDH, BB84, Shor's algorithm
(N = 15, simulator) and ML-KEM with a hybrid X25519 exchange. Toy sizes, for learning only.

## Install

    python -m venv venv
    venv\Scripts\activate            (Mac/Linux: source venv/bin/activate)
    python -m pip install ".[quantum]"

Leave out `[quantum]` to skip Qiskit (the Shor button then shows an install hint).

## Run

    cryptolab

If the command is not found, run `python -m cryptolab`. Use Tab or the mouse to move, `q` to quit.
