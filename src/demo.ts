import { PostmodernClient } from "./client.ts";
import { generateIdentity } from "./crypto.ts";
import { MockPaymentMethod } from "./payment.ts";
import { PostmodernServer } from "./server.ts";

async function main(): Promise<void> {
  let currentTime = Date.parse("2026-12-16T12:00:00.000Z");
  const clock = () => currentTime;

  const escrow = new MockPaymentMethod({ now: clock });

  const bobIdentity = await generateIdentity();
  const aliceIdentity = await generateIdentity();
  const spammerIdentity = await generateIdentity();
  const ghostIdentity = await generateIdentity();

  const spamKeywords = ["guaranteed 10x", "crypto giveaway", "urgent wire"];

  const bobServer = new PostmodernServer({
    identity: bobIdentity,
    depositAmount: "0.10",
    currency: "USD",
    expirySeconds: 600,
    paymentMethods: [escrow],
    now: clock,
    filterPart1: (part1) => {
      const text = `${part1.subject} ${part1.summary}`.toLowerCase();
      if (spamKeywords.some((kw) => text.includes(kw))) {
        return { decision: "reject", reason: "Matched spam policy" };
      }
      return {
        decision: "accept",
        reason: "Relevant Part 1 preview",
        allowlistSender: part1.senderName === "Alice",
      };
    },
  });

  // Minimal discovery servers for each sender so Bob can verify their hybrid PQ public keys.
  const makeSenderDiscoveryServer = (identity: typeof aliceIdentity) =>
    new PostmodernServer({
      identity,
      depositAmount: "0.10",
      currency: "USD",
      expirySeconds: 600,
      paymentMethods: [escrow],
      now: clock,
      filterPart1: () => ({ decision: "accept" }),
    });

  const aliceServer = makeSenderDiscoveryServer(aliceIdentity);
  const spammerServer = makeSenderDiscoveryServer(spammerIdentity);
  const ghostServer = makeSenderDiscoveryServer(ghostIdentity);

  await Promise.all([
    bobServer.start(),
    aliceServer.start(),
    spammerServer.start(),
    ghostServer.start(),
  ]);

  try {
    escrow.credit(aliceServer.discoveryUrl, "1.00");
    escrow.credit(spammerServer.discoveryUrl, "1.00");
    escrow.credit(ghostServer.discoveryUrl, "1.00");

    const alice = new PostmodernClient({
      discoveryUrl: aliceServer.discoveryUrl,
      identity: aliceIdentity,
      paymentMethods: [escrow],
      now: clock,
    });
    const spammer = new PostmodernClient({
      discoveryUrl: spammerServer.discoveryUrl,
      identity: spammerIdentity,
      paymentMethods: [escrow],
      now: clock,
    });
    const ghost = new PostmodernClient({
      discoveryUrl: ghostServer.discoveryUrl,
      identity: ghostIdentity,
      paymentMethods: [escrow],
      now: clock,
    });

    console.log("Postmodern v0.1 end-to-end demo (Hybrid Post-Quantum)");
    console.log("-----------------------------------------------------");
    console.log(`Signing suite    : ${bobIdentity.publicKeys.signing.suite}`);
    console.log(`Encryption suite : ${bobIdentity.publicKeys.encryption.suite}`);
    console.log(`Bob discovery URL: ${bobServer.discoveryUrl}`);
    console.log(
      `Initial balances : Alice=$${escrow.getBalance(aliceServer.discoveryUrl)} Spammer=$${escrow.getBalance(spammerServer.discoveryUrl)} Ghost=$${escrow.getBalance(ghostServer.discoveryUrl)} Bob=$${escrow.getBalance(bobServer.discoveryUrl)}\n`,
    );

    // 1. Happy path: Alice (unknown sender) sends a legitimate message with hybrid PQ atomic reveal.
    const happy = await alice.sendAtomicReveal({
      to: bobServer.discoveryUrl,
      part1: {
        subject: "Postgres index patch",
        summary: "Found a 4x speedup for your public benchmark query; full diff in Part 2.",
        senderName: "Alice",
      },
      part2Plaintext: "CREATE INDEX CONCURRENTLY idx_events_created ON events (tenant_id, created_at DESC);",
    });
    console.log("1) Legitimate cold outreach (hybrid PQ atomic reveal):");
    console.log(`   initial status : ${happy.initialReceipt.status} (deposit: ${happy.initialReceipt.depositDisposition})`);
    console.log(`   final status   : ${happy.finalReceipt?.status} (deposit: ${happy.finalReceipt?.depositDisposition})`);
    console.log(`   decrypted Part2: ${bobServer.getDeliveredMessages().at(-1)?.body}`);
    console.log(`   balances       : Alice=$${escrow.getBalance(aliceServer.discoveryUrl)} Bob=$${escrow.getBalance(bobServer.discoveryUrl)}\n`);

    // 2. Allowlisted 0-deposit fast path with optional Part 1 E2EE.
    const allowlisted = await alice.sendDirect({
      to: bobServer.discoveryUrl,
      part1: {
        subject: "Follow-up benchmark numbers",
        summary: "Here are the p99 latencies after applying the index.",
        senderName: "Alice",
      },
      body: "p99 dropped from 180ms to 42ms on 10M rows.",
      encryptPart1: true,
    });
    console.log("2) Follow-up from allowlisted sender (0-deposit fast path + E2EE Part 1):");
    console.log(`   http status    : ${allowlisted.httpStatus}`);
    console.log(`   part1 encrypted: ${allowlisted.envelope.part1.encrypted === true}`);
    console.log(`   receipt status : ${allowlisted.receipt.status} (deposit: ${allowlisted.receipt.depositDisposition})`);
    console.log(`   balances       : Alice=$${escrow.getBalance(aliceServer.discoveryUrl)} Bob=$${escrow.getBalance(bobServer.discoveryUrl)}\n`);

    // 3. Spam rejection: Spammer's Part 1 is rejected; Bob keeps deposit and discards Part 2.
    const spam = await spammer.sendAtomicReveal({
      to: bobServer.discoveryUrl,
      part1: {
        subject: "Guaranteed 10x crypto giveaway",
        summary: "Act now to double your holdings.",
        senderName: "PromoBot",
      },
      part2Plaintext: "https://spam.invalid/claim",
    });
    console.log("3) Spam rejection (receiver keeps deposit, discards Part 2):");
    console.log(`   http status    : ${spam.httpStatus}`);
    console.log(`   receipt status : ${spam.initialReceipt.status} (deposit: ${spam.initialReceipt.depositDisposition})`);
    console.log(`   balances       : Spammer=$${escrow.getBalance(spammerServer.discoveryUrl)} Bob=$${escrow.getBalance(bobServer.discoveryUrl)}\n`);

    // 4. Ghosting sender: Bob accepts Part 1 and locks conditional refund, but sender never reveals K.
    const ghosted = await ghost.sendAtomicReveal({
      to: bobServer.discoveryUrl,
      part1: {
        subject: "Security disclosure preview",
        summary: "Found a minor header issue; details in Part 2.",
        senderName: "Ghost",
      },
      part2Plaintext: "Never revealed.",
      autoReveal: false,
    });
    // Advance clock past expirySeconds (600s).
    currentTime += 601 * 1000;
    const expired = await bobServer.expireMessage(ghosted.envelope.id);
    const expiredReceipt = expired.body as { status: string; depositDisposition: string };
    console.log("4) Ghosting sender timeout (conditional refund expires, receiver keeps deposit):");
    console.log(`   initial status : ${ghosted.initialReceipt.status}`);
    console.log(`   expired status : ${expiredReceipt.status} (deposit: ${expiredReceipt.depositDisposition})`);
    console.log(`   balances       : Ghost=$${escrow.getBalance(ghostServer.discoveryUrl)} Bob=$${escrow.getBalance(bobServer.discoveryUrl)}`);
  } finally {
    await Promise.all([
      bobServer.close(),
      aliceServer.close(),
      spammerServer.close(),
      ghostServer.close(),
    ]);
  }
}

void main();
