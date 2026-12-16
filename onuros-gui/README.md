# Onuros GUI — Disabled Prototype

**Do not use this GUI to create or manage real funds.**

The current browser GUI derives placeholder addresses and view keys with SHA-256 from local entropy. It does not derive the canonical MAYO public key, create a valid shielded transaction, or verify a complete transaction proof. Its legacy vault uses CryptoJS password encryption with default parameters and localStorage; it is not an approved production key store.

In the security containment branch, wallet creation, unlock, restore, note sync, sending, faucet, and innocence-proof actions are disabled. The page displays a security warning.

This GUI must be replaced with the reviewed wallet library, a versioned KDF/AEAD vault, native secure storage where applicable, and a production-verified transaction pipeline before it can be re-enabled.
