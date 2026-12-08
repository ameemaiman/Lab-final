# Demo Bank (intentionally vulnerable)

This Flask app is a **deliberate** SQL injection target for the ML-WAF test
bench. It has its own SQLite database, its own process, and binds to
`127.0.0.1:5001` only.

- Use it for learning and testing only.
- It contains **no real data**. `seed.py` creates synthetic customers,
  accounts, transactions and a fake flag value.
- Every vulnerable line is marked `# VULNERABLE BY DESIGN`.
- Set `BANK_SECURE_MODE=1` to switch the same endpoints to parameterised
  queries; the classic payloads then fail.

## Run it

From the repository root:

```powershell
py -m demo_bank.seed
py -m demo_bank.run