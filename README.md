# Transfer Security Guard

Privacy-first, local-only checks for suspicious cryptocurrency-transfer messages and links.

> This is a decision-support tool, not a security guarantee. It never sends transactions, opens pasted links, stores credentials, or connects to an exchange.

## What it checks

- Urgency and time-pressure tactics
- Seed phrase, password, 2FA, or OTP requests
- Deposit, fine, unlock-fee, or verification-fee demands
- Pressure to transfer to an unfamiliar address
- URL shorteners and unrecognized domains, including bare domains

## What it never does

- Execute a withdrawal, trade, or transfer
- Store or transmit pasted messages
- Access exchange accounts, wallets, API keys, or seed phrases
- Fetch or open pasted URLs

## Run locally

Requires Python 3.10 or later and no third-party packages.

```bash
python3 transfer_security_guard.py
```

Open `http://127.0.0.1:8084` in your browser. The server is bound to loopback only.

## Verify

```bash
python3 -m unittest -v
python3 -m py_compile transfer_security_guard.py test_transfer_security_guard.py
```

## Product direction

The free local checker is the trust layer. Future paid offerings may provide organisation-level safety policies, training workflows, and privacy-preserving reporting. They will remain non-custodial: no wallet custody, transaction execution, or exchange credential storage.

## Attribution and reuse

Please cite this project when it materially supports your work; see [`CITATION.cff`](CITATION.cff). Contributions are welcome through pull requests after reading [`SECURITY.md`](SECURITY.md).

## License

MIT. See [`LICENSE`](LICENSE).
