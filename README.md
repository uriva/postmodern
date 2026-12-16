# Postmodern

An open messaging protocol with refundable anti-spam deposits, atomic reveal, and hybrid post-quantum cryptography.

Background essay: [how email should work](https://uriv.me/blog/how-email-should-work/)

## Overview

Email relies on a 1982 store-and-forward stack (SMTP, SPF, DKIM, DMARC, domain warmups, and opaque spam filters) built for humans scanning inboxes manually. When software agents handle drafting on the sending side and triage on the receiving side, messaging can be a plain HTTPS protocol backed by hybrid post-quantum identities, local allowlists, and economically enforced spam resistance.

Postmodern v0.1 replaces trust-based paid inboxes with a two-part **conditional refund (atomic reveal)** mechanism:

1. **Allowlisted senders** deliver messages directly with zero deposit (`200 OK`).
2. **Unknown senders** split a message into **Part 1** (a preview, optionally end-to-end encrypted to the receiver) and **Part 2** (the full message encrypted under a hybrid **X25519 + ML-KEM-768** shared secret bound with a 32-byte preimage `K` where `H = SHA-256(K)`), and attach a small refundable deposit (for example `$0.10`).
3. If the receiver's filter rejects Part 1 as spam, the receiver claims the deposit and discards Part 2.
4. If the receiver accepts Part 1, the receiver issues a **conditional refund** locked to `H` with an expiry window (`expiresAt`).
5. The sender claims the refund by revealing `K`, which simultaneously lets the receiver derive the decryption key for Part 2. Even though `K` becomes visible to payment-network observers (Lightning routing nodes or public on-chain logs) when the refund is claimed, third parties still cannot decrypt Part 2 without the receiver's `X25519 + ML-KEM-768` private keys.
6. If the sender disappears and never reveals `K` before `expiresAt`, the conditional refund expires and the receiver keeps the deposit to cover filtering cost.

## Hybrid Post-Quantum Cryptography

Every participant publishes two hybrid keypairs in `/.well-known/postmodern.json` (using audited pure-JS `@noble/post-quantum` NIST FIPS 203/204 implementations combined with Node 22+ Web Crypto):

- **Signing (`ed25519+ml-dsa-65`)**: Dual **Ed25519 + ML-DSA-65** (FIPS 204) signatures over the canonical envelope input. Both signatures are generated and both must verify.
- **Encryption (`x25519+ml-kem-768`)**: Hybrid **X25519 + ML-KEM-768** (FIPS 203) key encapsulation:
  - **Part 2 atomic reveal**: `AEAD_KEY = HKDF-SHA-256(ikm = ss_x25519 || ss_mlkem768 || K, salt = envelopeId, info = "postmodern-v0.1-part2")`. Prevents the receiver from reading Part 2 before `K` is revealed, and prevents payment observers from reading Part 2 after `K` is revealed (harvest-now-decrypt-later resistant).
  - **Part 1 E2EE (optional)**: `AEAD_KEY = HKDF-SHA-256(ikm = ss_x25519 || ss_mlkem768, salt = envelopeId, info = "postmodern-v0.1-part1")`, hiding previews from intermediate relays or hosted inbox frontends while still allowing plaintext Part 1 for simple debugging.

## Protocol Flow

```text
Sender                                    Payment Method                        Receiver Inbox
  |                                             |                                     |
  | 1. GET /.well-known/postmodern.json         |                                     |
  |---------------------------------------------------------------------------------->|
  |<----------------------------------------------------------------------------------|
  |    { inbox, publicKeys, deposit terms }     |                                     |
  |                                             |                                     |
  | 2. K = random(32), H = SHA-256(K)           |                                     |
  |    (ss_x, ss_pq, kem_ct) = HybridKEM(recv)  |                                     |
  |    key = HKDF(ss_x || ss_pq || K, id)       |                                     |
  |    part2 = AES-256-GCM(key, plaintext, AAD) |                                     |
  |    lockDeposit(amount) -------------------->|                                     |
  |                                             | (deposit locked)                    |
  |                                             |                                     |
  | 3. POST /inbox (Ed25519+ML-DSA-65 signed)   |                                     |
  |---------------------------------------------------------------------------------->|
  |                                             |           4. Verify dual PQ sigs    |
  |                                             |              Filter Part 1          |
  |                                             |                                     |
  |                          [Path A: Spam / Rejected]                                |
  |                                             |<--------- claimDeposit(depositId) --|
  |<----------------------------------------------------------------------------------|
  |    403 { status: "rejected", depositDisposition: "claimed_by_receiver" }          |
  |                                             |                                     |
  |                          [Path B: Accepted / Atomic Reveal]                       |
  |                                             |<-- createConditionalRefund(H, exp) -|
  |<----------------------------------------------------------------------------------|
  |    202 { status: "awaiting_reveal", refund: { refundId, secretHash: H, exp } }    |
  |                                             |                                     |
  | 5. claimConditionalRefund(refundId, K) ---->|                                     |
  |    (checks SHA-256(K) == H && now < exp)    | (refund settled; K revealed)        |
  |                                             |                                     |
  | 6. POST /inbox/:id/reveal { refundId, K }   |                                     |
  |---------------------------------------------------------------------------------->|
  |                                             |           7. Verify settled refund  |
  |                                             |              Decap KEM + HKDF + K   |
  |                                             |              Decrypt Part 2         |
  |<----------------------------------------------------------------------------------|
  |    200 { status: "delivered", depositDisposition: "refunded_to_sender" }          |
  |                                             |                                     |
  |                          [Path C: Sender Ghosts Past expiresAt]                   |
  |                                             |<-- expireConditionalRefund(refId) --|
  |                                             |    (deposit claimed by receiver)    |
```

## Quickstart

Requires **Node.js 22.18+** (uses native TypeScript execution, `node:test`, Web Crypto, and pure-JS `@noble/post-quantum`).

```bash
npm install

# Generate a hybrid PQ identity (Ed25519+ML-DSA-65 & X25519+ML-KEM-768)
# and a ready-to-host /.well-known/postmodern.json document
npm run keygen -- --domain example.com --out identity.json

# Run the test suite (atomic reveal, PQ signatures, Part 1/2 E2EE, vectors)
npm test

# Run the end-to-end local HTTP demo
npm run demo

# Run strict TypeScript type-checking
npm run typecheck
```

## Pluggable Payment Methods

Postmodern separates messaging semantics from settlement behind a five-method `PaymentMethod` interface:

- `lockDeposit`
- `claimDeposit`
- `createConditionalRefund(depositId, secretHash, expiresAt)`
- `claimConditionalRefund(refundId, secretKey)`
- `expireConditionalRefund(refundId)`

Included in v0.1:

- `mock`: Working in-memory hashlock escrow for local runs and automated tests.
- `lightning-htlc`: Documented profile and typed stub mapping conditional refunds to Lightning Network HTLC preimages.
- `x402-hashlock`: Documented profile and typed stub mapping deposits and conditional refunds to HTTP 402 and a USDC hashlock escrow contract on Base.

## Repository Layout

- `SPEC.md` - Postmodern v0.1 protocol specification
- `schemas/` - JSON Schemas for `.well-known/postmodern.json`, envelopes, and receipts
- `test-vectors/atomic-reveal.json` - Deterministic hybrid PQ test vector (`Ed25519+ML-DSA-65`, `X25519+ML-KEM-768`, `HKDF-SHA-256`, `AES-256-GCM`)
- `src/types.ts` - Shared protocol TypeScript types
- `src/crypto.ts` - Hybrid PQ keypair generation/serialization, dual signatures, KEM-bound Part 2 & optional Part 1 E2EE
- `src/keygen.ts` - CLI utility (`npm run keygen`) to generate hybrid PQ keypairs and `.well-known/postmodern.json`
- `src/payment.ts` - `PaymentMethod` interface, `MockPaymentMethod`, and typed stubs for `lightning-htlc` and `x402-hashlock`
- `src/server.ts` - Reference HTTP inbox server and discovery endpoint
- `src/client.ts` - Reference HTTP client supporting direct and atomic-reveal delivery (with optional Part 1 E2EE)
- `src/demo.ts` - Runnable end-to-end local demo
- `test/protocol.test.ts` - Protocol and hybrid PQ cryptographic test suite

## License

MIT. See [LICENSE](LICENSE).
