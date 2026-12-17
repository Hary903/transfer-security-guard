# Transfer Security Guard

Privacy-first, local-only checks for suspicious cryptocurrency-transfer messages and links.

> **Fast when routine. Friction when risky.**
>
> Transfer Security Guard is an adaptive risk engine for the human decision that happens *before* an irreversible crypto transfer. It keeps routine checks fast, then recommends stronger independent verification only when multiple risk signals accumulate.

> This is a decision-support tool, not a security guarantee. It never sends transactions, opens pasted links, stores credentials, or connects to an exchange.

## Why this is different

Most crypto security products focus on a wallet signature or an on-chain transaction. This project focuses earlier: the message, pressure, link, and transfer request that can persuade someone to send funds in the first place.

It is intentionally non-custodial and local-first. It does not need an exchange login, wallet connection, API key, or seed phrase to provide a useful pause-and-verify workflow.

## Adaptive risk model

| Risk level | Experience | Recommended action |
| --- | --- | --- |
| No matched signal | Fast local summary | Continue only after checking the official exchange app yourself. |
| One matched signal | Short step-up | Independently verify the sender, destination, and request through official channels. |
| Multiple matched signals | High-risk pause | Stop sending, logging in, or sharing information; use an official app or support channel to verify. |

The result never says that a message, link, or transfer is safe. No match is an **unknown** result, not approval.

## What it checks today

- Urgency and time-pressure tactics
- Seed phrase, password, 2FA, or OTP requests
- Deposit, fine, unlock-fee, or verification-fee demands
- Pressure to transfer to an unfamiliar address
- URL shorteners and unrecognized domains, including bare domains (repeat links from the same hostname count once)

## What it helps you do

- Turn a suspicious message into an explainable list of risk signals
- Pause before a transfer request becomes an irreversible action
- Follow an independent verification path instead of opening a supplied link
- Keep inspection local, without uploading pasted messages to this project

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

The checker accepts up to 12,000 Unicode code points after normalizing line
endings. Longer submissions are rejected rather than partially analyzed.
Result and form-error pages do not include the pasted text and ask the browser
not to cache the response. This does not clear browser history or the clipboard.

## Verify

```bash
python3 -m unittest -v
python3 -m py_compile transfer_security_guard.py test_transfer_security_guard.py
```

## Product direction

The free local checker is the trust layer. The roadmap is an **Adaptive Transfer Risk Engine** with faster routine scans, explainable risk signals, risk-based step-up guidance, and privacy-preserving local reports.

Future paid offerings may provide organisation-level safety policies, training workflows, and privacy-preserving reporting. They will remain non-custodial: no wallet custody, transaction execution, or exchange credential storage.

## Feedback

Use [GitHub Issues](https://github.com/Hary903/transfer-security-guard/issues) for product feedback. Never include seed phrases, private keys, passwords, one-time codes, or private transfer messages in an issue.

## Attribution and reuse

Please cite this project when it materially supports your work; see [`CITATION.cff`](CITATION.cff). Contributions are welcome through pull requests after reading [`SECURITY.md`](SECURITY.md).

## License

MIT. See [`LICENSE`](LICENSE).
