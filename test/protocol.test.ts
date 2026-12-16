import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { PostmodernClient } from "../src/client.ts";
import {
  buildPart2Aad,
  decryptPart1,
  decryptPart2,
  encryptPart1,
  encryptPart2,
  exportPrivateKeyFile,
  exportPublicKeys,
  generateIdentity,
  hexToBytes,
  importPrivateKeyFile,
  signEnvelope,
  verifyEnvelopeSignature,
} from "../src/crypto.ts";
import {
  LightningHtlcPaymentMethod,
  MockPaymentMethod,
  PaymentError,
  X402HashlockPaymentMethod,
} from "../src/payment.ts";
import { PostmodernServer } from "../src/server.ts";
import type {
  AtomicRevealEnvelope,
  EncryptedPart2,
  HybridSignature,
  Part1Preview,
  PaymentProof,
  Receipt,
  WellKnownPublicKeys,
} from "../src/types.ts";

interface IdentitySeeds {
  ed25519SeedHex: string;
  mlDsa65SeedHex: string;
  x25519SeedHex: string;
  mlKem768SeedHex: string;
}

interface AtomicRevealVector {
  version: string;
  inputs: {
    messageId: string;
    from: string;
    to: string;
    timestamp: string;
    senderSeeds: IdentitySeeds;
    recipientSeeds: IdentitySeeds;
    secretKeyHex: string;
    ivHex: string;
    ephemeralX25519SeedHex: string;
    mlKemMsgRandHex: string;
    part1: Part1Preview;
    plaintext: string;
    payment: PaymentProof;
  };
  derived: {
    secretHashHex: string;
    aadUtf8: string;
    senderPublicKeys: WellKnownPublicKeys;
    recipientPublicKeys: WellKnownPublicKeys;
  };
  expectedPart2: EncryptedPart2;
  expectedSignature: HybridSignature;
}

async function createTestHarness(initialTime = "2026-12-16T12:00:00.000Z") {
  let nowMs = Date.parse(initialTime);
  const clock = () => nowMs;
  const advanceMs = (deltaMs: number) => {
    nowMs += deltaMs;
  };

  const escrow = new MockPaymentMethod({ now: clock });
  const bobId = await generateIdentity();
  const aliceId = await generateIdentity();
  const spammerId = await generateIdentity();

  const bob = new PostmodernServer({
    identity: bobId,
    depositAmount: "0.10",
    currency: "USD",
    expirySeconds: 600,
    paymentMethods: [escrow],
    now: clock,
    filterPart1: (part1) => {
      if (part1.subject.toLowerCase().includes("spam")) {
        return { decision: "reject", reason: "Spam keyword detected" };
      }
      return {
        decision: "accept",
        reason: "Relevant preview",
        allowlistSender: part1.senderName === "Alice",
      };
    },
  });

  const makeSenderServer = (identity: typeof aliceId) =>
    new PostmodernServer({
      identity,
      depositAmount: "0.10",
      currency: "USD",
      expirySeconds: 600,
      paymentMethods: [escrow],
      now: clock,
      filterPart1: () => ({ decision: "accept" }),
    });

  const aliceServer = makeSenderServer(aliceId);
  const spammerServer = makeSenderServer(spammerId);

  await Promise.all([bob.start(), aliceServer.start(), spammerServer.start()]);

  escrow.credit(aliceServer.discoveryUrl, "1.00");
  escrow.credit(spammerServer.discoveryUrl, "1.00");

  const aliceClient = new PostmodernClient({
    discoveryUrl: aliceServer.discoveryUrl,
    identity: aliceId,
    paymentMethods: [escrow],
    now: clock,
  });

  const spammerClient = new PostmodernClient({
    discoveryUrl: spammerServer.discoveryUrl,
    identity: spammerId,
    paymentMethods: [escrow],
    now: clock,
  });

  const cleanup = async () => {
    await Promise.all([bob.close(), aliceServer.close(), spammerServer.close()]);
  };

  return {
    clock,
    advanceMs,
    escrow,
    bob,
    bobId,
    aliceServer,
    aliceId,
    aliceClient,
    spammerServer,
    spammerId,
    spammerClient,
    cleanup,
  };
}

test("deterministic hybrid PQ atomic-reveal test vector matches implementation", async () => {
  const vectorPath = new URL("../test-vectors/atomic-reveal.json", import.meta.url);
  const vector = JSON.parse(await readFile(vectorPath, "utf8")) as AtomicRevealVector;

  const sender = await generateIdentity({
    ed25519Seed: hexToBytes(vector.inputs.senderSeeds.ed25519SeedHex),
    mlDsa65Seed: hexToBytes(vector.inputs.senderSeeds.mlDsa65SeedHex),
    x25519Seed: hexToBytes(vector.inputs.senderSeeds.x25519SeedHex),
    mlKem768Seed: hexToBytes(vector.inputs.senderSeeds.mlKem768SeedHex),
  });
  const recipient = await generateIdentity({
    ed25519Seed: hexToBytes(vector.inputs.recipientSeeds.ed25519SeedHex),
    mlDsa65Seed: hexToBytes(vector.inputs.recipientSeeds.mlDsa65SeedHex),
    x25519Seed: hexToBytes(vector.inputs.recipientSeeds.x25519SeedHex),
    mlKem768Seed: hexToBytes(vector.inputs.recipientSeeds.mlKem768SeedHex),
  });

  assert.deepEqual(exportPublicKeys(sender), vector.derived.senderPublicKeys);
  assert.deepEqual(exportPublicKeys(recipient), vector.derived.recipientPublicKeys);

  const encrypted = await encryptPart2({
    plaintext: vector.inputs.plaintext,
    recipientEncryption: recipient.publicKeys.encryption,
    messageId: vector.inputs.messageId,
    from: vector.inputs.from,
    to: vector.inputs.to,
    secretKey: hexToBytes(vector.inputs.secretKeyHex),
    iv: hexToBytes(vector.inputs.ivHex),
    ephemeralX25519Seed: hexToBytes(vector.inputs.ephemeralX25519SeedHex),
    mlKemMsgRand: hexToBytes(vector.inputs.mlKemMsgRandHex),
  });

  assert.deepEqual(encrypted.part2, vector.expectedPart2);
  assert.equal(encrypted.part2.secretHash, vector.derived.secretHashHex);
  assert.equal(
    new TextDecoder().decode(
      buildPart2Aad({
        messageId: vector.inputs.messageId,
        from: vector.inputs.from,
        to: vector.inputs.to,
        secretHash: encrypted.part2.secretHash,
      }),
    ),
    vector.derived.aadUtf8,
  );

  const signed = await signEnvelope(
    {
      version: "0.1",
      id: vector.inputs.messageId,
      from: vector.inputs.from,
      to: vector.inputs.to,
      timestamp: vector.inputs.timestamp,
      mode: "atomic-reveal",
      part1: vector.inputs.part1,
      part2: encrypted.part2,
      payment: vector.inputs.payment,
    },
    sender,
    { deterministicMlDsa: true },
  );
  assert.deepEqual(signed.signature, vector.expectedSignature);
  assert.equal(await verifyEnvelopeSignature(signed, sender.publicKeys.signing), true);

  const decrypted = await decryptPart2({
    part2: vector.expectedPart2,
    secretKey: vector.inputs.secretKeyHex,
    recipientIdentity: recipient,
    messageId: vector.inputs.messageId,
    from: vector.inputs.from,
    to: vector.inputs.to,
  });
  assert.equal(decrypted, vector.inputs.plaintext);

  // Tampered AAD (different messageId) must fail AES-GCM verification.
  await assert.rejects(
    decryptPart2({
      part2: vector.expectedPart2,
      secretKey: vector.inputs.secretKeyHex,
      recipientIdentity: recipient,
      messageId: "msg_wrong_id",
      from: vector.inputs.from,
      to: vector.inputs.to,
    }),
  );

  // Wrong receiver private key MUST fail to decrypt Part 2 even WITH valid K.
  await assert.rejects(
    decryptPart2({
      part2: vector.expectedPart2,
      secretKey: vector.inputs.secretKeyHex,
      recipientIdentity: sender,
      messageId: vector.inputs.messageId,
      from: vector.inputs.from,
      to: vector.inputs.to,
    }),
  );
});

test("happy path: atomic reveal refunds deposit and delivers decrypted Part 2", async () => {
  const h = await createTestHarness();
  try {
    const doc = await h.aliceClient.discover(h.bob.discoveryUrl);
    assert.equal(doc.version, "0.1");
    assert.equal(doc.deposit.amount, "0.10");
    assert.equal(doc.deposit.paymentMethods[0].id, "mock");

    const result = await h.aliceClient.sendAtomicReveal({
      to: h.bob.discoveryUrl,
      part1: {
        subject: "Database replication bug report",
        summary: "Found a minimal reproduction for WAL truncation on failover.",
        senderName: "Alice",
      },
      part2Plaintext: "Full reproduction script and patch attached here.",
    });

    assert.equal(result.initialReceipt.status, "awaiting_reveal");
    assert.equal(result.initialReceipt.depositDisposition, "refund_pending");
    assert.equal(result.httpStatus, 200);
    assert.equal(result.finalReceipt?.status, "delivered");
    assert.equal(result.finalReceipt?.depositDisposition, "refunded_to_sender");

    const delivered = h.bob.getDeliveredMessages();
    assert.equal(delivered.length, 1);
    assert.equal(delivered[0].body, "Full reproduction script and patch attached here.");
    assert.equal(delivered[0].mode, "atomic-reveal");

    // Alice got her $0.10 deposit back; Bob kept $0.00.
    assert.equal(h.escrow.getBalance(h.aliceServer.discoveryUrl), "1.00");
    assert.equal(h.escrow.getBalance(h.bob.discoveryUrl), "0.00");
    assert.equal(h.bob.isAllowlisted(h.aliceServer.discoveryUrl), true);
  } finally {
    await h.cleanup();
  }
});

test("spam rejection: receiver keeps deposit and discards Part 2", async () => {
  const h = await createTestHarness();
  try {
    const result = await h.spammerClient.sendAtomicReveal({
      to: h.bob.discoveryUrl,
      part1: {
        subject: "Urgent spam offer",
        summary: "Buy 10,000 leads today.",
        senderName: "PromoBot",
      },
      part2Plaintext: "Should never be decrypted.",
    });

    assert.equal(result.httpStatus, 403);
    assert.equal(result.initialReceipt.status, "rejected");
    assert.equal(result.initialReceipt.depositDisposition, "claimed_by_receiver");
    assert.equal(result.finalReceipt, undefined);
    assert.equal(h.bob.getDeliveredMessages().length, 0);

    // Spammer lost $0.10; Bob collected $0.10.
    assert.equal(h.escrow.getBalance(h.spammerServer.discoveryUrl), "0.90");
    assert.equal(h.escrow.getBalance(h.bob.discoveryUrl), "0.10");

    const deposit = await h.escrow.getDeposit(result.depositId);
    assert.equal(deposit?.status, "claimed");
  } finally {
    await h.cleanup();
  }
});

test("ghosting sender timeout: conditional refund expires and receiver keeps deposit", async () => {
  const h = await createTestHarness();
  try {
    const sent = await h.aliceClient.sendAtomicReveal({
      to: h.bob.discoveryUrl,
      part1: {
        subject: "Potential collaboration",
        summary: "Short preview that passes filter, but sender disappears.",
        senderName: "Ghost",
      },
      part2Plaintext: "Secret Part 2 that sender never reveals.",
      autoReveal: false,
    });

    assert.equal(sent.httpStatus, 202);
    assert.equal(sent.initialReceipt.status, "awaiting_reveal");
    const refund = sent.initialReceipt.refund;
    assert.ok(refund);

    // Expiring before expiresAt must fail with 409.
    const premature = await h.bob.expireMessage(sent.envelope.id);
    assert.equal(premature.status, 409);

    // Wrong key K must be rejected by the payment method hashlock.
    const wrongKey = new Uint8Array(32).fill(0xff);
    await assert.rejects(
      h.escrow.claimConditionalRefund(refund.refundId, wrongKey),
      (err: unknown) => err instanceof PaymentError && err.code === "HASH_MISMATCH",
    );

    // Advance past the 600-second expiry window.
    h.advanceMs(601 * 1000);

    // Late reveal attempt by sender must fail.
    await assert.rejects(
      h.escrow.claimConditionalRefund(
        refund.refundId,
        hexToBytes(sent.secretKeyHex),
      ),
      (err: unknown) => err instanceof PaymentError && err.code === "REFUND_EXPIRED",
    );

    // Receiver expires the conditional refund via HTTP endpoint and claims the deposit.
    const expireRes = await fetch(
      `${h.bob.inboxUrl}/${encodeURIComponent(sent.envelope.id)}/expire`,
      { method: "POST" },
    );
    assert.equal(expireRes.status, 410);
    const expiredReceipt = await expireRes.json() as Receipt;
    assert.equal(expiredReceipt.status, "expired");
    assert.equal(expiredReceipt.depositDisposition, "claimed_by_receiver");

    assert.equal(h.bob.getDeliveredMessages().length, 0);
    assert.equal(h.escrow.getBalance(h.aliceServer.discoveryUrl), "0.90");
    assert.equal(h.escrow.getBalance(h.bob.discoveryUrl), "0.10");
  } finally {
    await h.cleanup();
  }
});

test("allowlisted 0-deposit fast path and 402 fallback for unknown senders", async () => {
  const h = await createTestHarness();
  try {
    // Unknown sender attempting direct mode gets 402 Payment Required with deposit terms.
    const strangerDirect = await h.aliceClient.sendDirect({
      to: h.bob.discoveryUrl,
      part1: {
        subject: "First contact",
        summary: "Trying direct mode before allowlisting.",
        senderName: "Alice",
      },
      body: "Direct body",
    });
    assert.equal(strangerDirect.httpStatus, 402);
    assert.equal(strangerDirect.receipt.status, "payment_required");
    assert.equal(strangerDirect.receipt.paymentTerms?.amount, "0.10");

    // Allowlist Alice on Bob's inbox.
    h.bob.addToAllowlist(h.aliceServer.discoveryUrl);

    // Now Alice delivers with 0 deposit.
    const allowlistedDirect = await h.aliceClient.sendDirect({
      to: h.bob.discoveryUrl,
      part1: {
        subject: "Allowlisted follow-up",
        summary: "Zero-deposit message from known contact.",
        senderName: "Alice",
      },
      body: "No deposit needed.",
    });
    assert.equal(allowlistedDirect.httpStatus, 200);
    assert.equal(allowlistedDirect.receipt.status, "delivered");
    assert.equal(allowlistedDirect.receipt.depositDisposition, "none");
    assert.equal(h.escrow.getBalance(h.aliceServer.discoveryUrl), "1.00");
    assert.equal(h.escrow.getBalance(h.bob.discoveryUrl), "0.00");

    const delivered = h.bob.getDeliveredMessages();
    assert.equal(delivered.length, 1);
    assert.equal(delivered[0].mode, "direct");
    assert.equal(delivered[0].body, "No deposit needed.");
  } finally {
    await h.cleanup();
  }
});

test("tampered Ed25519 or ML-DSA-65 signature is rejected with 401", async () => {
  const h = await createTestHarness();
  try {
    const encrypted = await encryptPart2({
      plaintext: "tampered test",
      recipientEncryption: h.bobId.publicKeys.encryption,
      messageId: "msg_tampered_1",
      from: h.aliceServer.discoveryUrl,
      to: h.bob.discoveryUrl,
    });
    const deposit = await h.escrow.lockDeposit({
      sender: h.aliceServer.discoveryUrl,
      receiver: h.bob.discoveryUrl,
      amount: "0.10",
      currency: "USD",
      messageId: "msg_tampered_1",
    });
    const signed = await signEnvelope(
      {
        version: "0.1",
        id: "msg_tampered_1",
        from: h.aliceServer.discoveryUrl,
        to: h.bob.discoveryUrl,
        timestamp: new Date(h.clock()).toISOString(),
        mode: "atomic-reveal",
        part1: { subject: "Original subject", summary: "Original summary" },
        part2: encrypted.part2,
        payment: {
          method: "mock",
          depositId: deposit.depositId,
          amount: "0.10",
          currency: "USD",
        },
      },
      h.aliceId,
    ) as AtomicRevealEnvelope;

    assert.equal(await verifyEnvelopeSignature(signed, h.aliceId.publicKeys.signing), true);

    // 1. Tampered payload fails verification.
    const tamperedBody: AtomicRevealEnvelope = {
      ...signed,
      part1: { subject: "Altered subject", summary: "Original summary" },
    };
    assert.equal(await verifyEnvelopeSignature(tamperedBody, h.aliceId.publicKeys.signing), false);

    // 2. Tampered Ed25519 signature (with intact ML-DSA-65 signature) must fail.
    const flipChar = (s: string, prefixLen: number) => {
      const ch = s[prefixLen];
      return s.slice(0, prefixLen) + (ch === "A" ? "B" : "A") + s.slice(prefixLen + 1);
    };
    const tamperedEd25519: AtomicRevealEnvelope = {
      ...signed,
      signature: {
        ...signed.signature,
        ed25519: flipChar(signed.signature.ed25519, "ed25519:".length),
      },
    };
    assert.equal(await verifyEnvelopeSignature(tamperedEd25519, h.aliceId.publicKeys.signing), false);
    const resEd = await fetch(h.bob.inboxUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(tamperedEd25519),
    });
    assert.equal(resEd.status, 401);

    // 3. Tampered ML-DSA-65 signature (with intact Ed25519 signature) must fail.
    const tamperedMlDsa: AtomicRevealEnvelope = {
      ...signed,
      signature: {
        ...signed.signature,
        mlDsa65: flipChar(signed.signature.mlDsa65, "ml-dsa-65:".length),
      },
    };
    assert.equal(await verifyEnvelopeSignature(tamperedMlDsa, h.aliceId.publicKeys.signing), false);
    const resMlDsa = await fetch(h.bob.inboxUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(tamperedMlDsa),
    });
    assert.equal(resMlDsa.status, 401);
  } finally {
    await h.cleanup();
  }
});

test("wrong receiver private key cannot decrypt Part 2 even with valid K", async () => {
  const bob = await generateIdentity();
  const eavesdropper = await generateIdentity();
  const messageId = "msg_confidential_1";
  const from = "https://alice.example/.well-known/postmodern.json";
  const to = "https://bob.example/.well-known/postmodern.json";

  const bundle = await encryptPart2({
    plaintext: "Confidential payload even after K is broadcast on-chain",
    recipientEncryption: bob.publicKeys.encryption,
    messageId,
    from,
    to,
  });

  // Intended receiver with valid K decrypts cleanly.
  const plaintext = await decryptPart2({
    part2: bundle.part2,
    secretKey: bundle.secretKeyHex,
    recipientIdentity: bob,
    messageId,
    from,
    to,
  });
  assert.equal(plaintext, "Confidential payload even after K is broadcast on-chain");

  // Third party who observed K on-chain/HTLC cannot decrypt without Bob's X25519 + ML-KEM-768 keys.
  await assert.rejects(
    decryptPart2({
      part2: bundle.part2,
      secretKey: bundle.secretKeyHex,
      recipientIdentity: eavesdropper,
      messageId,
      from,
      to,
    }),
  );
});

test("optional Part 1 E2EE hides preview from relays and delivers cleanly end-to-end", async () => {
  const h = await createTestHarness();
  try {
    const result = await h.aliceClient.sendAtomicReveal({
      to: h.bob.discoveryUrl,
      part1: {
        subject: "Private security audit",
        summary: "Encrypted preview hidden from relays.",
        senderName: "Alice",
      },
      part2Plaintext: "Full confidential audit report.",
      encryptPart1: true,
    });

    assert.equal(result.envelope.part1.encrypted, true);
    assert.equal(result.httpStatus, 200);
    assert.equal(result.finalReceipt?.status, "delivered");
    assert.equal(result.finalReceipt?.depositDisposition, "refunded_to_sender");

    const delivered = h.bob.getDeliveredMessages();
    assert.equal(delivered.length, 1);
    assert.equal(delivered[0].part1.subject, "Private security audit");
    assert.equal(delivered[0].body, "Full confidential audit report.");

    // Eavesdropper cannot decrypt encrypted Part 1.
    const encryptedPart1 = await encryptPart1({
      part1: { subject: "Secret preview", summary: "Relay cannot read this" },
      recipientEncryption: h.bobId.publicKeys.encryption,
      messageId: "msg_p1_e2ee",
      from: h.aliceServer.discoveryUrl,
      to: h.bob.discoveryUrl,
    });
    const decryptedPart1 = await decryptPart1({
      part1: encryptedPart1,
      recipientIdentity: h.bobId,
      messageId: "msg_p1_e2ee",
      from: h.aliceServer.discoveryUrl,
      to: h.bob.discoveryUrl,
    });
    assert.equal(decryptedPart1.subject, "Secret preview");

    await assert.rejects(
      decryptPart1({
        part1: encryptedPart1,
        recipientIdentity: h.spammerId,
        messageId: "msg_p1_e2ee",
        from: h.aliceServer.discoveryUrl,
        to: h.bob.discoveryUrl,
      }),
    );
  } finally {
    await h.cleanup();
  }
});

test("hybrid PQ keypair export/import round-trip preserves signing and decryption", async () => {
  const original = await generateIdentity();
  const keyFile = await exportPrivateKeyFile(original, {
    id: "https://alice.example/.well-known/postmodern.json",
    inbox: "https://alice.example/inbox",
  });
  const restored = await importPrivateKeyFile(keyFile);

  assert.deepEqual(exportPublicKeys(restored), exportPublicKeys(original));

  const bundle = await encryptPart2({
    plaintext: "Round-trip decryption check",
    recipientEncryption: original.publicKeys.encryption,
    messageId: "msg_roundtrip_1",
    from: "https://bob.example/.well-known/postmodern.json",
    to: "https://alice.example/.well-known/postmodern.json",
  });
  const decrypted = await decryptPart2({
    part2: bundle.part2,
    secretKey: bundle.secretKeyHex,
    recipientIdentity: restored,
    messageId: "msg_roundtrip_1",
    from: "https://bob.example/.well-known/postmodern.json",
    to: "https://alice.example/.well-known/postmodern.json",
  });
  assert.equal(decrypted, "Round-trip decryption check");

  const signed = await signEnvelope(
    {
      version: "0.1",
      id: "msg_roundtrip_sig",
      from: "https://alice.example/.well-known/postmodern.json",
      to: "https://bob.example/.well-known/postmodern.json",
      timestamp: "2026-12-16T12:00:00.000Z",
      mode: "direct",
      part1: { subject: "Hello", summary: "Round-trip signature" },
      body: "Signed with restored hybrid PQ identity",
    },
    restored,
  );
  assert.equal(await verifyEnvelopeSignature(signed, original.publicKeys.signing), true);
});

test("lightning-htlc and x402-hashlock stubs expose typed offers and fail cleanly", async () => {
  const ln = new LightningHtlcPaymentMethod({
    network: "mainnet",
    nodePubkey: "02" + "a".repeat(64),
  });
  assert.equal(ln.id, "lightning-htlc");
  assert.equal(ln.describeOffer().details?.network, "mainnet");
  await assert.rejects(
    ln.lockDeposit({
      sender: "https://a.example",
      receiver: "https://b.example",
      amount: "100",
      currency: "SAT",
      messageId: "msg_ln",
    }),
    (err: unknown) => err instanceof PaymentError && err.code === "NOT_IMPLEMENTED",
  );

  const x402 = new X402HashlockPaymentMethod({
    chain: "base",
    asset: "USDC",
    escrowContract: "0x" + "1".repeat(40),
    recipientAddress: "0x" + "2".repeat(40),
  });
  assert.equal(x402.id, "x402-hashlock");
  assert.equal(x402.describeOffer().details?.chain, "base");
  await assert.rejects(
    x402.createConditionalRefund("dep_1", "0".repeat(64), Date.now() + 60_000),
    (err: unknown) => err instanceof PaymentError && err.code === "NOT_IMPLEMENTED",
  );
});
