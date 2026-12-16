import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  decryptPart1,
  decryptPart2,
  exportPublicKeys,
  isEncryptedPart1,
  verifyEnvelopeSignature,
} from "./crypto.ts";
import type { PostmodernIdentity } from "./crypto.ts";
import { parseAmountUnits, PaymentError } from "./payment.ts";
import type { PaymentMethod } from "./payment.ts";
import { PROTOCOL_VERSION } from "./types.ts";
import type {
  AtomicRevealEnvelope,
  DepositTerms,
  Envelope,
  Part1Preview,
  Receipt,
  RefundDetails,
  RevealRequest,
  WellKnownDocument,
} from "./types.ts";

export interface FilterDecision {
  decision: "accept" | "reject";
  reason?: string;
  allowlistSender?: boolean;
}

export type Part1Filter = (
  part1: Part1Preview,
  envelope: AtomicRevealEnvelope,
) => Promise<FilterDecision> | FilterDecision;

export interface DeliveredMessage {
  messageId: string;
  from: string;
  to: string;
  timestamp: string;
  mode: "direct" | "atomic-reveal";
  part1: Part1Preview;
  part1Encrypted: boolean;
  body: string;
  deliveredAt: string;
}

interface PendingRevealRecord {
  envelope: AtomicRevealEnvelope;
  resolvedPart1: Part1Preview;
  part1Encrypted: boolean;
  refund: RefundDetails;
  allowlistSender: boolean;
}

export interface PostmodernServerOptions {
  identity: PostmodernIdentity;
  depositAmount: string;
  currency: string;
  expirySeconds: number;
  paymentMethods: PaymentMethod[];
  filterPart1: Part1Filter;
  allowlist?: Iterable<string>;
  now?: () => number;
  replayWindowMs?: number;
  resolveDiscovery?: (discoveryUrl: string) => Promise<WellKnownDocument>;
}

const DEFAULT_REPLAY_WINDOW_MS = 5 * 60 * 1000;

export class PostmodernServer {
  private readonly identity: PostmodernIdentity;
  private readonly depositAmount: string;
  private readonly currency: string;
  private readonly expirySeconds: number;
  private readonly paymentMethods = new Map<string, PaymentMethod>();
  private readonly filterPart1: Part1Filter;
  private readonly allowlist: Set<string>;
  private readonly now: () => number;
  private readonly replayWindowMs: number;
  private readonly resolveDiscoveryFn: (discoveryUrl: string) => Promise<WellKnownDocument>;

  private readonly receipts = new Map<string, Receipt>();
  private readonly pendingReveals = new Map<string, PendingRevealRecord>();
  private readonly delivered: DeliveredMessage[] = [];
  private readonly seenMessageIds = new Set<string>();

  private server: http.Server | undefined;
  private baseUrl = "";

  constructor(options: PostmodernServerOptions) {
    this.identity = options.identity;
    this.depositAmount = options.depositAmount;
    this.currency = options.currency;
    this.expirySeconds = options.expirySeconds;
    for (const method of options.paymentMethods) {
      this.paymentMethods.set(method.id, method);
    }
    this.filterPart1 = options.filterPart1;
    this.allowlist = new Set(options.allowlist ?? []);
    this.now = options.now ?? (() => Date.now());
    this.replayWindowMs = options.replayWindowMs ?? DEFAULT_REPLAY_WINDOW_MS;
    this.resolveDiscoveryFn = options.resolveDiscovery ?? defaultResolveDiscovery;
  }

  get discoveryUrl(): string {
    if (!this.baseUrl) {
      throw new Error("Server has not been started yet");
    }
    return `${this.baseUrl}/.well-known/postmodern.json`;
  }

  get inboxUrl(): string {
    if (!this.baseUrl) {
      throw new Error("Server has not been started yet");
    }
    return `${this.baseUrl}/inbox`;
  }

  getDepositTerms(): DepositTerms {
    return {
      amount: this.depositAmount,
      currency: this.currency,
      expirySeconds: this.expirySeconds,
      paymentMethods: Array.from(this.paymentMethods.values()).map((m) => m.describeOffer()),
    };
  }

  getWellKnownDocument(): WellKnownDocument {
    return {
      version: PROTOCOL_VERSION,
      id: this.discoveryUrl,
      inbox: this.inboxUrl,
      publicKeys: exportPublicKeys(this.identity),
      deposit: this.getDepositTerms(),
    };
  }

  addToAllowlist(senderDiscoveryUrl: string): void {
    this.allowlist.add(senderDiscoveryUrl);
  }

  isAllowlisted(senderDiscoveryUrl: string): boolean {
    return this.allowlist.has(senderDiscoveryUrl);
  }

  getReceipt(messageId: string): Receipt | undefined {
    return this.receipts.get(messageId);
  }

  getDeliveredMessages(): DeliveredMessage[] {
    return [...this.delivered];
  }

  async start(port = 0, host = "127.0.0.1"): Promise<string> {
    if (this.server) {
      return this.baseUrl;
    }

    this.server = http.createServer((req, res) => {
      void this.handleNodeRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once("error", reject);
      this.server!.listen(port, host, () => resolve());
    });

    const address = this.server.address() as AddressInfo;
    this.baseUrl = `http://${host}:${address.port}`;
    return this.baseUrl;
  }

  async close(): Promise<void> {
    if (!this.server) {
      return;
    }
    const srv = this.server;
    this.server = undefined;
    await new Promise<void>((resolve, reject) => {
      srv.close((err) => (err ? reject(err) : resolve()));
    });
  }

  async handleEnvelope(envelope: Envelope): Promise<{ status: number; body: Receipt | { error: string } }> {
    if (!envelope || typeof envelope !== "object") {
      return { status: 400, body: { error: "Malformed envelope" } };
    }
    if (envelope.version !== PROTOCOL_VERSION) {
      return { status: 400, body: { error: `Unsupported protocol version: ${String(envelope.version)}` } };
    }
    if (!envelope.id || !envelope.from || !envelope.to || !envelope.timestamp || !envelope.part1) {
      return { status: 400, body: { error: "Missing required envelope fields" } };
    }
    if (envelope.to !== this.discoveryUrl) {
      return { status: 400, body: { error: "Envelope recipient does not match this inbox" } };
    }
    if (this.seenMessageIds.has(envelope.id)) {
      return { status: 409, body: { error: `Duplicate message id: ${envelope.id}` } };
    }

    const sentMs = Date.parse(envelope.timestamp);
    if (Number.isNaN(sentMs) || Math.abs(this.now() - sentMs) > this.replayWindowMs) {
      return { status: 401, body: { error: "Envelope timestamp outside allowed replay window" } };
    }

    let senderDoc: WellKnownDocument;
    try {
      senderDoc = await this.resolveDiscoveryFn(envelope.from);
    } catch (err) {
      return {
        status: 401,
        body: { error: `Failed to resolve sender discovery document: ${(err as Error).message}` },
      };
    }

    const validSignature = await verifyEnvelopeSignature(envelope, senderDoc.publicKeys.signing);
    if (!validSignature) {
      return { status: 401, body: { error: "Invalid hybrid Ed25519 + ML-DSA-65 envelope signature" } };
    }

    let resolvedPart1: Part1Preview;
    let part1Encrypted = false;
    if (isEncryptedPart1(envelope.part1)) {
      part1Encrypted = true;
      try {
        resolvedPart1 = await decryptPart1({
          part1: envelope.part1,
          recipientIdentity: this.identity,
          messageId: envelope.id,
          from: envelope.from,
          to: envelope.to,
        });
      } catch (err) {
        return {
          status: 400,
          body: { error: `Failed to decrypt encrypted Part 1: ${(err as Error).message}` },
        };
      }
    } else {
      resolvedPart1 = {
        subject: envelope.part1.subject,
        summary: envelope.part1.summary,
        ...(envelope.part1.senderName !== undefined ? { senderName: envelope.part1.senderName } : {}),
      };
    }

    if (envelope.mode === "direct") {
      if (!this.allowlist.has(envelope.from)) {
        const receipt: Receipt = {
          version: PROTOCOL_VERSION,
          messageId: envelope.id,
          status: "payment_required",
          timestamp: new Date(this.now()).toISOString(),
          depositDisposition: "none",
          paymentTerms: this.getDepositTerms(),
          reason: "Sender is not allowlisted; refundable deposit required for atomic reveal",
        };
        return { status: 402, body: receipt };
      }

      this.seenMessageIds.add(envelope.id);
      const deliveredAt = new Date(this.now()).toISOString();
      this.delivered.push({
        messageId: envelope.id,
        from: envelope.from,
        to: envelope.to,
        timestamp: envelope.timestamp,
        mode: "direct",
        part1: resolvedPart1,
        part1Encrypted,
        body: envelope.body,
        deliveredAt,
      });

      const receipt: Receipt = {
        version: PROTOCOL_VERSION,
        messageId: envelope.id,
        status: "delivered",
        timestamp: deliveredAt,
        depositDisposition: "none",
      };
      this.receipts.set(envelope.id, receipt);
      return { status: 200, body: receipt };
    }

    if (envelope.mode !== "atomic-reveal" || !envelope.part2 || !envelope.payment) {
      return { status: 400, body: { error: "Atomic reveal envelope requires part2 and payment" } };
    }

    const method = this.paymentMethods.get(envelope.payment.method);
    if (!method) {
      return {
        status: 400,
        body: { error: `Unsupported payment method: ${envelope.payment.method}` },
      };
    }

    const deposit = await method.getDeposit(envelope.payment.depositId);
    if (!deposit) {
      return { status: 400, body: { error: `Deposit ${envelope.payment.depositId} not found` } };
    }
    if (deposit.status !== "locked") {
      return { status: 400, body: { error: `Deposit is not locked (status: ${deposit.status})` } };
    }
    if (deposit.sender !== envelope.from || deposit.receiver !== this.discoveryUrl) {
      return { status: 400, body: { error: "Deposit sender or receiver does not match envelope" } };
    }
    if (deposit.messageId !== envelope.id) {
      return { status: 400, body: { error: "Deposit messageId does not match envelope id" } };
    }
    if (deposit.currency !== this.currency) {
      return { status: 400, body: { error: `Deposit currency ${deposit.currency} does not match ${this.currency}` } };
    }
    if (parseAmountUnits(deposit.amount) < parseAmountUnits(this.depositAmount)) {
      return {
        status: 400,
        body: { error: `Deposit amount ${deposit.amount} is below required ${this.depositAmount}` },
      };
    }

    this.seenMessageIds.add(envelope.id);
    const filterDecision = await this.filterPart1(resolvedPart1, envelope);

    if (filterDecision.decision === "reject") {
      await method.claimDeposit(deposit.depositId);
      const receipt: Receipt = {
        version: PROTOCOL_VERSION,
        messageId: envelope.id,
        status: "rejected",
        timestamp: new Date(this.now()).toISOString(),
        depositDisposition: "claimed_by_receiver",
        reason: filterDecision.reason ?? "Rejected by Part 1 filter",
      };
      this.receipts.set(envelope.id, receipt);
      return { status: 403, body: receipt };
    }

    const expiresAtMs = this.now() + this.expirySeconds * 1000;
    const refundRecord = await method.createConditionalRefund(
      deposit.depositId,
      envelope.part2.secretHash,
      expiresAtMs,
    );

    const refundDetails: RefundDetails = {
      refundId: refundRecord.refundId,
      method: method.id,
      depositId: deposit.depositId,
      secretHash: refundRecord.secretHash,
      expiresAt: new Date(refundRecord.expiresAt).toISOString(),
    };

    this.pendingReveals.set(envelope.id, {
      envelope,
      resolvedPart1,
      part1Encrypted,
      refund: refundDetails,
      allowlistSender: filterDecision.allowlistSender ?? false,
    });

    const receipt: Receipt = {
      version: PROTOCOL_VERSION,
      messageId: envelope.id,
      status: "awaiting_reveal",
      timestamp: new Date(this.now()).toISOString(),
      depositDisposition: "refund_pending",
      refund: refundDetails,
      reason: filterDecision.reason,
    };
    this.receipts.set(envelope.id, receipt);
    return { status: 202, body: receipt };
  }

  async completeReveal(
    messageId: string,
    revealReq?: RevealRequest,
  ): Promise<{ status: number; body: Receipt | { error: string } }> {
    const pending = this.pendingReveals.get(messageId);
    if (!pending) {
      const existing = this.receipts.get(messageId);
      if (existing) {
        return { status: 409, body: { error: `Message ${messageId} is already in state "${existing.status}"` } };
      }
      return { status: 404, body: { error: `Message ${messageId} not found` } };
    }

    if (revealReq?.refundId && revealReq.refundId !== pending.refund.refundId) {
      return { status: 400, body: { error: "refundId does not match pending conditional refund" } };
    }

    const method = this.paymentMethods.get(pending.refund.method);
    if (!method) {
      return { status: 500, body: { error: "Payment method unavailable" } };
    }

    const refund = await method.getConditionalRefund(pending.refund.refundId);
    if (!refund || refund.status !== "claimed" || !refund.revealedSecretHex) {
      return {
        status: 409,
        body: { error: "Conditional refund has not been claimed on the payment method yet" },
      };
    }

    if (revealReq?.secretKey && revealReq.secretKey.toLowerCase() !== refund.revealedSecretHex) {
      return { status: 400, body: { error: "Provided secretKey does not match settled refund preimage" } };
    }

    this.pendingReveals.delete(messageId);

    let plaintext: string;
    try {
      plaintext = await decryptPart2({
        part2: pending.envelope.part2,
        secretKey: refund.revealedSecretHex,
        recipientIdentity: this.identity,
        messageId: pending.envelope.id,
        from: pending.envelope.from,
        to: pending.envelope.to,
      });
    } catch (err) {
      const failedReceipt: Receipt = {
        version: PROTOCOL_VERSION,
        messageId,
        status: "decrypt_failed",
        timestamp: new Date(this.now()).toISOString(),
        depositDisposition: "refunded_to_sender",
        refund: pending.refund,
        reason: `Part 2 decryption failed: ${(err as Error).message}`,
      };
      this.receipts.set(messageId, failedReceipt);
      return { status: 422, body: failedReceipt };
    }

    const deliveredAt = new Date(this.now()).toISOString();
    this.delivered.push({
      messageId: pending.envelope.id,
      from: pending.envelope.from,
      to: pending.envelope.to,
      timestamp: pending.envelope.timestamp,
      mode: "atomic-reveal",
      part1: pending.resolvedPart1,
      part1Encrypted: pending.part1Encrypted,
      body: plaintext,
      deliveredAt,
    });

    if (pending.allowlistSender) {
      this.allowlist.add(pending.envelope.from);
    }

    const receipt: Receipt = {
      version: PROTOCOL_VERSION,
      messageId,
      status: "delivered",
      timestamp: deliveredAt,
      depositDisposition: "refunded_to_sender",
      refund: pending.refund,
    };
    this.receipts.set(messageId, receipt);
    return { status: 200, body: receipt };
  }

  async expireMessage(messageId: string): Promise<{ status: number; body: Receipt | { error: string } }> {
    const pending = this.pendingReveals.get(messageId);
    if (!pending) {
      const existing = this.receipts.get(messageId);
      if (existing) {
        return { status: 409, body: { error: `Message ${messageId} is already in state "${existing.status}"` } };
      }
      return { status: 404, body: { error: `Message ${messageId} not found` } };
    }

    const method = this.paymentMethods.get(pending.refund.method);
    if (!method) {
      return { status: 500, body: { error: "Payment method unavailable" } };
    }

    try {
      await method.expireConditionalRefund(pending.refund.refundId);
    } catch (err) {
      if (err instanceof PaymentError && err.code === "NOT_YET_EXPIRED") {
        return { status: 409, body: { error: err.message } };
      }
      throw err;
    }

    this.pendingReveals.delete(messageId);
    const receipt: Receipt = {
      version: PROTOCOL_VERSION,
      messageId,
      status: "expired",
      timestamp: new Date(this.now()).toISOString(),
      depositDisposition: "claimed_by_receiver",
      refund: pending.refund,
      reason: "Conditional refund expired before sender revealed secret key",
    };
    this.receipts.set(messageId, receipt);
    return { status: 410, body: receipt };
  }

  private async handleNodeRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    try {
      const url = new URL(req.url ?? "/", this.baseUrl || "http://127.0.0.1");
      const method = req.method ?? "GET";

      if (method === "GET" && url.pathname === "/.well-known/postmodern.json") {
        sendJson(res, 200, this.getWellKnownDocument());
        return;
      }

      if (method === "POST" && url.pathname === "/inbox") {
        const body = await readJsonBody(req) as Envelope;
        const result = await this.handleEnvelope(body);
        sendJson(res, result.status, result.body);
        return;
      }

      const revealMatch = /^\/inbox\/([^/]+)\/reveal$/.exec(url.pathname);
      if (method === "POST" && revealMatch) {
        const messageId = decodeURIComponent(revealMatch[1]);
        const body = await readJsonBody(req) as RevealRequest;
        const result = await this.completeReveal(messageId, body);
        sendJson(res, result.status, result.body);
        return;
      }

      const expireMatch = /^\/inbox\/([^/]+)\/expire$/.exec(url.pathname);
      if (method === "POST" && expireMatch) {
        const messageId = decodeURIComponent(expireMatch[1]);
        const result = await this.expireMessage(messageId);
        sendJson(res, result.status, result.body);
        return;
      }

      const statusMatch = /^\/inbox\/([^/]+)$/.exec(url.pathname);
      if (method === "GET" && statusMatch) {
        const messageId = decodeURIComponent(statusMatch[1]);
        const receipt = this.receipts.get(messageId);
        if (!receipt) {
          sendJson(res, 404, { error: `Message ${messageId} not found` });
          return;
        }
        sendJson(res, 200, receipt);
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 400, { error: (err as Error).message });
    }
  }
}

async function defaultResolveDiscovery(discoveryUrl: string): Promise<WellKnownDocument> {
  const response = await fetch(discoveryUrl, {
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} fetching ${discoveryUrl}`);
  }
  return await response.json() as WellKnownDocument;
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      if (!text) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(text));
      } catch {
        reject(new Error("Invalid JSON request body"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}
