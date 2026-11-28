# Verifiable Wallet Service

Development and build tooling require **Node.js 24 or newer**. When using the parent Mystery Gift workspace, pnpm selects its pinned Node 24 runtime automatically.

This service provides the live Mystery Gift vault and signing runtime at `https://vault.mysterygift.fun`.

## Current Scope

- Phala TEE-backed signing
- Solana and Base wallet operations
- internal transfer and marketplace validation helpers
- bearer-token protected service-to-service API

Production money routes (`/transfer-usdc`, `/transfer-nft`, `/sign-transaction`) require `REDIS_URL` and fail closed with 503 if Redis is unavailable.

See [DEPLOYMENT.md](DEPLOYMENT.md) for the current deployment contract.

Solana `POST /transfer-usdc` also requires a stable caller-supplied `operationId`.
Use persistent Redis 6.2 or later with eviction disabled. Keep the same ID
and exact payout parameters on retry. A pending response includes a signature
for reconciliation. The journal stores signed bytes and their blockhash expiry
before submission. Retry resubmits those same bytes while the transaction is
valid, then observes the existing signature. An expired or older journal entry
without signed bytes stays pending until chain evidence resolves it. Switch daily-limit storage at a UTC day boundary or
account for the old day's spend before accepting payouts under the new cap.

Set `SOLANA_NETWORK=mainnet-beta` or `SOLANA_NETWORK=devnet` for USDC
payouts. This selects the mint and operation journal namespace. A provider RPC
URL that does not clearly identify one of those networks requires this setting.
Unknown or invalid network configuration returns HTTP 503 before a payout is
prepared. Existing URLs containing exactly one of `mainnet` and `devnet`
retain their inferred selection when the setting is absent.
