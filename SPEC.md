# Postmodern Protocol Specification (v0.1)

Status: Draft v0.1

## 1. Purpose and Scope

Postmodern is an HTTPS messaging protocol designed for agent-to-agent and person-to-person communication without SMTP, IMAP, DNS deliverability gymnastics, or centralized clearinghouses.

Naive paid-inbox designs suffer from two failure modes:

1. If a receiver unconditionally keeps a fee upon delivery, receivers can pocket fees from legitimate senders and ignore them anyway.
2. If refunds rely on receiver goodwill, senders cannot verify that legitimate outreach will actually be refunded.

Postmodern v0.1 resolves both with **conditional refund / atomic reveal**: an unknown sender splits a message into a plaintext preview (Part 1) and an encrypted body (Part 2), locks a deposit, and only receives a refund when revealing the decryption key `K` after the receiver accepts Part 1.

## 2. Discovery

Every inbox publishes a static JSON document at:

```text
https://<domain>/.well-known/postmodern.json
```

Hosted multi-tenant providers may alternatively expose per-identity discovery URLs (for example `https://example.com/.well-known/postmodern/alice.json`), provided the `id` field equals the canonical HTTPS URL of the document.

### 2.1 Discovery Document Fields

Schema: `schemas/well-known.schema.json`

- `version` (string, required): Must be `"0.1"`.
- `id` (URI string, required): Canonical URL of this discovery document. Also serves as the participant's protocol identifier (`from` / `to`).
- `inbox` (URI string, required): HTTPS endpoint accepting `POST` envelope submissions.
- `publicKey` (string, required): Ed25519 public key encoded as `ed25519:<base64url(raw_32_bytes)>` (unpadded base64url, 43 characters after the prefix).
- `deposit` (object, required):
  - `amount` (decimal string, required): Required deposit amount, matching `^[0-9]+(\.[0-9]{1,6})?$`.
  - `currency` (string, required): Currency or unit identifier (for example `"USD"`, `"USDC"`, `"SAT"`).
  - `expirySeconds` (integer, required): Seconds after acceptance before an unclaimed conditional refund expires.
  - `paymentMethods` (non-empty array, required): Ordered list of `{ id, details? }` offers accepted by the inbox.

## 3. Envelope Format and Ed25519 Signing

Schema: `schemas/envelope.schema.json`

All messages are submitted as signed JSON envelopes via `POST` to the recipient's `inbox` URL.

### 3.1 Common Fields

- `version`: `"0.1"`
- `id`: Sender-generated unique message identifier (1..128 chars).
- `from`: Sender's discovery document URI.
- `to`: Receiver's discovery document URI.
- `timestamp`: ISO-8601 UTC timestamp (`date-time`). Receivers SHOULD reject envelopes outside a bounded replay window (default 5 minutes) and MUST reject duplicate `id` values.
- `mode`: Either `"direct"` or `"atomic-reveal"`.
- `part1`: `{ subject, summary, senderName? }` plaintext preview.
- `signature`: `ed25519:<base64url(sig_64_bytes)>`.

### 3.2 Canonical Signing Input

To avoid JSON key-ordering ambiguity across languages, signatures are computed over a deterministic newline-delimited UTF-8 string:

```text
postmodern-v0.1:envelope
id:<id>
from:<from>
to:<to>
timestamp:<timestamp>
mode:<mode>
part1:<sha256_hex(canonical_part1_json)>
body:<sha256_hex(body) or empty>
part2:<algorithm>:<iv>:<secretHash>:<sha256_hex(ciphertext)> or empty
payment:<method>:<depositId>:<amount>:<currency> or empty
```

Where `canonical_part1_json` is:

```json
{"subject":<part1.subject>,"summary":<part1.summary>,"senderName":<part1.senderName ?? "">}
```

serialized with keys in the exact order `subject`, `summary`, `senderName` and no extra whitespace.

- In `"direct"` mode: `body` is `body:<sha256_hex(body)>`, while `part2:` and `payment:` have empty values after the colon.
- In `"atomic-reveal"` mode: `body:` has an empty value after the colon, while `part2:` and `payment:` are populated as shown.

Receivers MUST resolve `envelope.from` over HTTPS, extract `publicKey`, and verify `envelope.signature` before inspecting `part1` for delivery or settlement.

## 4. Atomic Reveal Cryptography

In `"atomic-reveal"` mode, the sender performs the following before submitting the envelope:

1. Generate a cryptographically random 32-byte key `K`.
2. Compute `H = lower_hex(SHA-256(K))` (64 lowercase hex characters).
3. Generate a fresh 12-byte random nonce `iv`.
4. Construct UTF-8 Additional Authenticated Data (AAD):

```text
postmodern-v0.1:part2
<messageId>
<from>
<to>
<secretHash>
```

5. Encrypt the UTF-8 Part 2 plaintext with **AES-256-GCM** using key `K`, nonce `iv`, AAD above, and a 128-bit authentication tag.
6. Encode `iv` and `ciphertext||tag` as unpadded `base64url` strings.

Binding `(messageId, from, to, secretHash)` into AES-GCM AAD prevents cross-message ciphertext splicing or replay across recipients. A deterministic test vector is provided in `test-vectors/atomic-reveal.json`.

## 5. Delivery Modes and State Machine

### 5.1 Allowlisted Fast Path (`mode: "direct"`)

If `from` is on the receiver's local allowlist:

- Sender submits a `"direct"` envelope with `body` and zero deposit.
- Receiver verifies the signature, records delivery, and returns `200 OK` with `status: "delivered"`, `depositDisposition: "none"`.

If `from` is NOT on the receiver's allowlist and sends `mode: "direct"`:

- Receiver returns `402 Payment Required` with `status: "payment_required"`, `depositDisposition: "none"`, and `paymentTerms` copied from the receiver's discovery document.

### 5.2 Stranger Atomic Reveal (`mode: "atomic-reveal"`)

State transitions for a message submitted in `"atomic-reveal"` mode:

```text
                    +--> [rejected]         (403, deposit claimed by receiver)
                    |
[submitted] --------+--> [awaiting_reveal]  (202, conditional refund locked to H)
                             |
                             +--> [delivered] (200, K revealed, refund claimed, Part 2 decrypted)
                             |
                             +--> [expired]   (410, now >= expiresAt, receiver claims deposit)
```

Step-by-step:

1. **Deposit lock**: Sender locks `deposit.amount` in `deposit.currency` using one of the receiver's advertised `paymentMethods`, obtaining `depositId`.
2. **Envelope submission**: Sender posts the signed `"atomic-reveal"` envelope (`part1`, `part2`, `payment`) to `inbox`.
3. **Receiver validation**: Receiver validates schema, timestamp replay window, unique `id`, Ed25519 signature, and verifies via the payment method that `depositId` is currently locked for `(from, to, messageId)` with sufficient amount and matching currency.
4. **Part 1 triage**:
   - **Reject**: Receiver calls `claimDeposit(depositId)`, discards `part2`, and returns `403 Forbidden` with receipt `status: "rejected"`, `depositDisposition: "claimed_by_receiver"`.
   - **Accept**: Receiver computes `expiresAt = now + expirySeconds * 1000` and calls `createConditionalRefund(depositId, part2.secretHash, expiresAt)`. Receiver returns `202 Accepted` with receipt `status: "awaiting_reveal"`, `depositDisposition: "refund_pending"`, and `refund` metadata.
5. **Conditional refund claim and reveal**:
   - Before `expiresAt`, sender verifies `refund.secretHash == H`, then calls `claimConditionalRefund(refundId, K)` on the payment method.
   - The payment method verifies `SHA-256(K) == secretHash` and `now < expiresAt`, refunds the deposit to the sender, and records/emits `K`.
   - Sender notifies `POST /inbox/:messageId/reveal` with `{ refundId, secretKey? }`.
   - Receiver reads the settled conditional refund from the payment method (verifying `status == "claimed"` and extracting the revealed `K`), checks `SHA-256(K) == part2.secretHash`, and decrypts `part2` via AES-256-GCM.
   - Receiver delivers the plaintext message, optionally adds `from` to its local allowlist, and returns `200 OK` with `status: "delivered"`, `depositDisposition: "refunded_to_sender"`.
6. **Ghosting timeout**:
   - If the sender never reveals `K` before `expiresAt`, the receiver (via `POST /inbox/:messageId/expire` or a background timer) calls `expireConditionalRefund(refundId)` once `now >= expiresAt`.
   - The payment method transfers the deposit to the receiver. Receipt transitions to `status: "expired"`, `depositDisposition: "claimed_by_receiver"` (`410 Gone`).

### 5.3 Decryption Failure After Claim

If the sender committed to a random `K` that hashes to `H` (`SHA-256(K) == H`) but encrypted garbage or used a mismatched `iv`/AAD so AES-GCM decryption fails after claiming the refund, the receiver transitions the receipt to `status: "decrypt_failed"` (`422 Unprocessable Entity`), discards the message, and does not allowlist the sender.

## 6. Pluggable Payment Method Interface

Settlement backends implement five operations:

- `lockDeposit(params) -> DepositRecord`: Sender locks `amount` of `currency` for `(sender, receiver, messageId)` in state `"locked"`.
- `claimDeposit(depositId) -> DepositRecord`: Receiver claims a `"locked"` deposit (Part 1 rejected), moving it to `"claimed"`.
- `createConditionalRefund(depositId, secretHash, expiresAt) -> ConditionalRefundRecord`: Receiver converts a `"locked"` deposit into `"refund_pending"` with a `"pending"` conditional refund bound to `secretHash` and `expiresAt`.
- `claimConditionalRefund(refundId, secretKey) -> ConditionalRefundRecord`: Before `expiresAt`, anyone holding `secretKey` such that `SHA-256(secretKey) == secretHash` claims the refund back to the sender and exposes `secretKey` to the receiver.
- `expireConditionalRefund(refundId) -> ConditionalRefundRecord`: At or after `expiresAt`, if still `"pending"`, receiver expires the refund and claims the deposit.

### 6.1 `mock` Profile

In-memory hashlock escrow for deterministic tests and local demonstrations.

### 6.2 `lightning-htlc` Profile

Maps conditional refunds to Bitcoin Lightning Network Hash Time-Locked Contracts (HTLCs):

- `lockDeposit`: Sender pays a receiver deposit invoice (BOLT-11 or hold invoice).
- `claimDeposit`: Receiver settles or retains the deposit upon Part 1 rejection.
- `createConditionalRefund`: Receiver routes a Lightning HTLC back to the sender locked to `payment_hash = H` with CLTV expiry aligned to `expiresAt`.
- `claimConditionalRefund`: Sender settles the incoming HTLC by releasing preimage `K`. Lightning routing guarantees the receiver learns `K` atomically upon settlement.
- `expireConditionalRefund`: If the sender does not reveal `K` before CLTV expiry, the HTLC times out and funds remain with the receiver.

### 6.3 `x402-hashlock` Profile

Maps deposits and conditional refunds to HTTP 402 + USDC on Base via an on-chain hashlock escrow contract:

- `lockDeposit`: Sender attaches an HTTP 402 payment authorization (EIP-3009 `transferWithAuthorization`) funding `escrow.deposit(depositId, receiver, amount)` in USDC.
- `claimDeposit`: Receiver calls `escrow.claimDeposit(depositId)` after rejecting Part 1.
- `createConditionalRefund`: Receiver calls `escrow.lockRefund(depositId, secretHash, expiresAt)` on Base.
- `claimConditionalRefund`: Sender calls `escrow.claimRefund(refundId, K)`. The contract checks `sha256(K) == secretHash` and `block.timestamp < expiresAt`, transfers USDC back to sender, and emits `RefundClaimed(refundId, K)` so the receiver recovers `K` from chain state.
- `expireConditionalRefund`: Once `block.timestamp >= expiresAt`, receiver calls `escrow.expireRefund(refundId)` to collect the USDC deposit.

## 7. Security Considerations

- **Receiver honesty before reveal**: Part 2 is encrypted with `K`, which the receiver does not know until the sender claims the conditional refund. The receiver cannot read Part 2 and keep the deposit at the same time.
- **Sender anti-griefing**: If a sender submits a plausible Part 1 to waste receiver triage time and refuses to reveal `K`, the conditional refund expires at `expiresAt` and the receiver keeps the deposit.
- **Replay protection**: Receivers enforce both a timestamp window (`replayWindowMs`) and unique message `id` tracking, and check that `deposit.messageId == envelope.id`, `deposit.sender == envelope.from`, and `deposit.receiver == receiverDiscoveryUrl`.
- **Key rotation and SSRF**: Receivers fetching `envelope.from` over HTTPS MUST validate that `from` is an HTTPS URL (in production) and disallow private/loopback IP ranges to prevent SSRF.
- **Receipt schema**: `schemas/receipt.schema.json`.
