# Postmodern

An open messaging protocol with refundable anti-spam deposits and atomic reveal.

Background essay: [how email should work](https://uriv.me/blog/how-email-should-work/)

## Overview

Email relies on a 1982 store-and-forward stack (SMTP, SPF, DKIM, DMARC, domain warmups, and opaque spam filters) built for humans scanning inboxes manually. When software agents handle drafting on the sending side and triage on the receiving side, messaging can be a plain HTTPS protocol backed by Ed25519 identities, local allowlists, and economically enforced spam resistance.

Postmodern v0.1 replaces trust-based paid inboxes with a two-part **conditional refund (atomic reveal)** mechanism:

1. **Allowlisted senders** deliver messages directly with zero deposit (`200 OK`).
2. **Unknown senders** split a message into **Part 1** (a plaintext preview) and **Part 2** (the full message encrypted under a random 32-byte key `K` with `H = SHA-256(K)`), and attach a small refundable deposit (for example `$0.10`).
3. If the receiver's filter rejects Part 1 as spam, the receiver claims the deposit and discards Part 2.
4. If the receiver accepts Part 1, the receiver issues a **conditional refund** locked to `H` with an expiry window (`expiresAt`).
5. The sender claims the refund by revealing `K`, which simultaneously lets the receiver decrypt Part 2. Legitimate outreach ends up costing nothing.
6. If the sender disappears and never reveals `K` before `expiresAt`, the conditional refund expires and the receiver keeps the deposit to cover filtering cost.

## Protocol Flow

```text
Sender                                    Payment Method                        Receiver Inbox
  |                                             |                                     |
  | 1. GET /.well-known/postmodern.json         |                                     |
  |---------------------------------------------------------------------------------->|
  |<----------------------------------------------------------------------------------|
  |    { inbox, publicKey, deposit terms }      |                                     |
  |                                             |                                     |
  | 2. K = random(32), H = SHA-256(K)           |                                     |
  |    part2 = AES-256-GCM(K, plaintext, AAD)   |                                     |
  |    lockDeposit(amount) -------------------->|                                     |
  |                                             | (deposit locked)                    |
  |                                             |                                     |
  | 3. POST /inbox (signed: part1, part2, H, depositId)                               |
  |---------------------------------------------------------------------------------->|
  |                                             |           4. Verify Ed25519 sig     |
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
  |                                             |              Decrypt Part 2 with K  |
  |<----------------------------------------------------------------------------------|
  |    200 { status: "delivered", depositDisposition: "refunded_to_sender" }          |
  |                                             |                                     |
  |                          [Path C: Sender Ghosts Past expiresAt]                   |
  |                                             |<-- expireConditionalRefund(refId) --|
  |                                             |    (deposit claimed by receiver)    |
```

## Quickstart

Requires **Node.js 22.18+** (uses native TypeScript execution, `node:test`, and Web Crypto with zero external dependencies).

```bash
# Run the test suite (atomic reveal, spam rejection, ghosting timeout, allowlist, vectors)
npm test

# Run the end-to-end local HTTP demo
npm run demo
```

On Node 22.6 through 22.17, pass `--experimental-strip-types`:

```bash
node --experimental-strip-types --test test/protocol.test.ts
node --experimental-strip-types src/demo.ts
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
- `test-vectors/atomic-reveal.json` - Deterministic AES-256-GCM and SHA-256 hashlock vector
- `src/types.ts` - Shared protocol TypeScript types
- `src/crypto.ts` - Ed25519 envelope signing and AES-256-GCM Part 2 encryption via Web Crypto
- `src/payment.ts` - `PaymentMethod` interface, `MockPaymentMethod`, and typed stubs for `lightning-htlc` and `x402-hashlock`
- `src/server.ts` - Reference HTTP inbox server and discovery endpoint
- `src/client.ts` - Reference HTTP client supporting direct and atomic-reveal delivery
- `src/demo.ts` - Runnable end-to-end local demo
- `test/protocol.test.ts` - Protocol and cryptographic test suite

## License

MIT. See [LICENSE](LICENSE).
