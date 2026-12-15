# Onuros Desktop Wallet — Disabled Prototype

**Do not use this application to create or manage real funds.**

The current Node.js backend simulates wallet creation, faucet credits, notes, and transfers locally. It does not derive valid Onuros wallet keys, create signed shielded transactions, or submit valid transactions to consensus. The previous implementation could display a balance and transfer receipt that did not exist on-chain.

In the security containment branch:
- Vault create/unlock, faucet, send, and history endpoints return HTTP 503.
- The HTTP server binds only to 127.0.0.1.
- Wildcard CORS has been removed; state-changing requests require the exact loopback origin and JSON content type.
- POST bodies are limited to 1 MiB.
- The UI displays an explicit warning.

This prototype must be replaced with the audited wallet library and the production transaction-verification pipeline before it can be enabled. It is not a release candidate.
