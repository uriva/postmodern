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
- `publicKeys` (object, required): Hybrid classical + post-quantum public keys (NIST FIPS 203 & 204):
  - `signing`: `{ suite: "ed25519+ml-dsa-65", ed25519: "ed25519:<base64url(32B)>", mlDsa65: "ml-dsa-65:<base64url(1952B)>" }`
  - `encryption`: `{ suite: "x25519+ml-kem-768", x25519: "x25519:<base64url(32B)>", mlKem768: "ml-kem-768:<base64url(1184B)>" }`
- `deposit` (object, required):
  - `amount` (decimal string, required): Required deposit amount, matching `^[0-9]+(\.[0-9]{1,6})?$`.
  - `currency` (string, required): Currency or unit identifier (for example `"USD"`, `"USDC"`, `"SAT"`).
  - `expirySeconds` (integer, required): Seconds after acceptance before an unclaimed conditional refund expires.
  - `paymentMethods` (non-empty array, required): Ordered list of `{ id, details? }` offers accepted by the inbox.

## 3. Envelope Format and Hybrid Post-Quantum Signing

Schema: `schemas/envelope.schema.json`

All messages are submitted as signed JSON envelopes via `POST` to the recipient's `inbox` URL.
Tooling (`npm run keygen` / `generateIdentity()`) generates hybrid keypairs and `/.well-known/postmodern.json` snippets.

### 3.1 Common Fields

- `version`: `"0.1"`
- `id`: Sender-generated unique message identifier (1..128 chars).
- `from`: Sender's discovery document URI.
- `to`: Receiver's discovery document URI.
- `timestamp`: ISO-8601 UTC timestamp (`date-time`). Receivers SHOULD reject envelopes outside a bounded replay window (default 5 minutes) and MUST reject duplicate `id` values.
- `mode`: Either `"direct"` or `"atomic-reveal"`.
- `part1`: Plaintext `{ encrypted?: false, subject, summary, senderName? }` or hybrid E2EE `{ encrypted: true, suite: "x25519+ml-kem-768", algorithm: "aes-256-gcm", x25519EphemeralPublicKey, mlKem768Ciphertext, iv, ciphertext }`.
- `signature`: `{ suite: "ed25519+ml-dsa-65", ed25519: "ed25519:<base64url(64B)>", mlDsa65: "ml-dsa-65:<base64url(3309B)>" }`. Both signatures MUST verify.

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
part2:<suite>:<algorithm>:<x25519EphemeralPublicKey>:<sha256_hex(mlKem768Ciphertext)>:<iv>:<secretHash>:<sha256_hex(ciphertext)> or empty
payment:<method>:<depositId>:<amount>:<currency> or empty
```

Where `canonical_part1_json` is:

- For plaintext `part1`: `{"subject":<part1.subject>,"summary":<part1.summary>,"senderName":<part1.senderName ?? "">}`
- For encrypted `part1` (`encrypted: true`): `{"encrypted":true,"suite":<suite>,"algorithm":<algorithm>,"x25519EphemeralPublicKey":<pk>,"mlKem768Ciphertext":<ct>,"iv":<iv>,"ciphertext":<ciphertext>}`

serialized with keys in the exact order shown and no extra whitespace.

- In `"direct"` mode: `body` is `body:<sha256_hex(body)>`, while `part2:` and `payment:` have empty values after the colon.
- In `"atomic-reveal"` mode: `body:` has an empty value after the colon, while `part2:` and `payment:` are populated as shown.

Receivers MUST resolve `envelope.from` over HTTPS, extract `publicKeys.signing`, and verify BOTH `ed25519` and `mlDsa65` signatures in `envelope.signature` before inspecting `part1` for delivery or settlement.

## 4. Hybrid Post-Quantum Encryption & Atomic Reveal

When `K` (32-byte preimage, `H = SHA-256(K)`) is revealed to claim a Lightning HTLC or on-chain hashlock refund, `K` becomes visible to third parties. To guarantee post-quantum confidentiality even after `K` is public, Part 2 binds a hybrid **X25519 + ML-KEM-768** KEM shared secret with `K`:

1. Generate a cryptographically random 32-byte preimage `K` and compute `H = lower_hex(SHA-256(K))`.
2. Perform hybrid KEM encapsulation to the receiver's `publicKeys.encryption`:
   - Generate an ephemeral X25519 keypair and compute `ss_x25519 = X25519(eph_sk, receiver_x25519_pk)`.
   - Encapsulate against `receiver_mlkem768_pk` using ML-KEM-768 (FIPS 203), yielding `(ss_mlkem768, mlKem768Ciphertext)`.
3. Derive the 256-bit AEAD key via **HKDF-SHA-256**:
   - `AEAD_KEY = HKDF-SHA-256(ikm = ss_x25519 || ss_mlkem768 || K, salt = envelope.id, info = "postmodern-v0.1-part2")`.
4. Generate a fresh 12-byte random nonce `iv` and construct UTF-8 Additional Authenticated Data (AAD):

```text
postmodern-v0.1:part2
<messageId>
<from>
<to>
<secretHash>
```

5. Encrypt the UTF-8 Part 2 plaintext with **AES-256-GCM** using `AEAD_KEY`, `iv`, AAD above, and a 128-bit authentication tag.
6. Attach `suite: "x25519+ml-kem-768"`, `x25519EphemeralPublicKey`, `mlKem768Ciphertext`, `iv`, `ciphertext`, and `secretHash`.

Optional **Part 1 E2EE** uses the same hybrid KEM with `AEAD_KEY = HKDF-SHA-256(ikm = ss_x25519 || ss_mlkem768, salt = envelope.id, info = "postmodern-v0.1-part1")` and AAD `postmodern-v0.1:part1\n<messageId>\n<from>\n<to>`, so relays or hosted servers cannot read Part 1 either (plaintext Part 1 remains supported for simplicity and debugging).

Binding `(messageId, from, to, secretHash)` into AES-GCM AAD prevents cross-message ciphertext splicing or replay across recipients. A deterministic hybrid PQ test vector is provided in `test-vectors/atomic-reveal.json`.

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
3. **Receiver validation**: Receiver validates schema, timestamp replay window, unique `id`, hybrid `Ed25519 + ML-DSA-65` signature, and verifies via the payment method that `depositId` is currently locked for `(from, to, messageId)` with sufficient amount and matching currency.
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

- **Receiver honesty before reveal**: Part 2 requires both the receiver's `X25519 + ML-KEM-768` private keys AND preimage `K`, which the receiver does not know until the sender claims the conditional refund. The receiver cannot read Part 2 and keep the deposit at the same time.
- **Post-quantum confidentiality after public `K` reveal**: When `K` is revealed on Lightning or on-chain, third-party observers still cannot decrypt Part 2 because `AEAD_KEY` mixes `ss_x25519 || ss_mlkem768 || K` via HKDF-SHA-256.
- **Sender anti-griefing**: If a sender submits a plausible Part 1 to waste receiver triage time and refuses to reveal `K`, the conditional refund expires at `expiresAt` and the receiver keeps the deposit.
- **Replay protection**: Receivers enforce both a timestamp window (`replayWindowMs`) and unique message `id` tracking, and check that `deposit.messageId == envelope.id`, `deposit.sender == envelope.from`, and `deposit.receiver == receiverDiscoveryUrl`.
- **Key rotation and SSRF**: Receivers fetching `envelope.from` over HTTPS MUST validate that `from` is an HTTPS URL (in production) and disallow private/loopback IP ranges to prevent SSRF.
- **Receipt schema**: `schemas/receipt.schema.json`.
