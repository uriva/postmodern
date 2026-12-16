import { encryptPart1, encryptPart2, signEnvelope } from "./crypto.ts";
import type { PostmodernIdentity } from "./crypto.ts";
import type { PaymentMethod } from "./payment.ts";
import { PROTOCOL_VERSION } from "./types.ts";
import type {
  AtomicRevealEnvelope,
  DirectEnvelope,
  Part1Payload,
  Part1Preview,
  Receipt,
  WellKnownDocument,
} from "./types.ts";

export interface PostmodernClientOptions {
  discoveryUrl: string;
  identity: PostmodernIdentity;
  paymentMethods?: PaymentMethod[];
  now?: () => number;
}

export interface DirectSendResult {
  httpStatus: number;
  receipt: Receipt;
  envelope: DirectEnvelope;
}

export interface AtomicRevealSendResult {
  httpStatus: number;
  initialReceipt: Receipt;
  finalReceipt?: Receipt;
  envelope: AtomicRevealEnvelope;
  depositId: string;
  secretKeyHex: string;
  secretHash: string;
}

export class PostmodernClient {
  readonly discoveryUrl: string;
  private readonly identity: PostmodernIdentity;
  private readonly paymentMethods = new Map<string, PaymentMethod>();
  private readonly now: () => number;

  constructor(options: PostmodernClientOptions) {
    this.discoveryUrl = options.discoveryUrl;
    this.identity = options.identity;
    for (const method of options.paymentMethods ?? []) {
      this.paymentMethods.set(method.id, method);
    }
    this.now = options.now ?? (() => Date.now());
  }

  async discover(recipientDiscoveryUrl: string): Promise<WellKnownDocument> {
    const res = await fetch(recipientDiscoveryUrl, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      throw new Error(`Discovery failed (${res.status}) for ${recipientDiscoveryUrl}`);
    }
    return await res.json() as WellKnownDocument;
  }

  async sendDirect(params: {
    to: string;
    part1: Part1Preview;
    body: string;
    encryptPart1?: boolean;
    messageId?: string;
  }): Promise<DirectSendResult> {
    const doc = await this.discover(params.to);
    const messageId = params.messageId ?? `msg_${crypto.randomUUID()}`;
    const part1Payload: Part1Payload = params.encryptPart1
      ? await encryptPart1({
          part1: params.part1,
          recipientEncryption: doc.publicKeys.encryption,
          messageId,
          from: this.discoveryUrl,
          to: doc.id,
        })
      : params.part1;

    const unsigned = {
      version: PROTOCOL_VERSION,
      id: messageId,
      from: this.discoveryUrl,
      to: doc.id,
      timestamp: new Date(this.now()).toISOString(),
      mode: "direct" as const,
      part1: part1Payload,
      body: params.body,
    };
    const envelope = await signEnvelope(unsigned, this.identity) as DirectEnvelope;

    const res = await fetch(doc.inbox, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    });
    const receipt = await res.json() as Receipt;
    return {
      httpStatus: res.status,
      receipt,
      envelope,
    };
  }

  async sendAtomicReveal(params: {
    to: string;
    part1: Part1Preview;
    part2Plaintext: string;
    encryptPart1?: boolean;
    paymentMethodId?: string;
    messageId?: string;
    autoReveal?: boolean;
  }): Promise<AtomicRevealSendResult> {
    const doc = await this.discover(params.to);
    const chosenOffer = params.paymentMethodId
      ? doc.deposit.paymentMethods.find((m) => m.id === params.paymentMethodId)
      : doc.deposit.paymentMethods.find((m) => this.paymentMethods.has(m.id));

    if (!chosenOffer) {
      throw new Error("No mutually supported payment method found in recipient discovery document");
    }

    const paymentMethod = this.paymentMethods.get(chosenOffer.id);
    if (!paymentMethod) {
      throw new Error(`Client does not have payment method "${chosenOffer.id}" configured`);
    }

    const messageId = params.messageId ?? `msg_${crypto.randomUUID()}`;
    const part1Payload: Part1Payload = params.encryptPart1
      ? await encryptPart1({
          part1: params.part1,
          recipientEncryption: doc.publicKeys.encryption,
          messageId,
          from: this.discoveryUrl,
          to: doc.id,
        })
      : params.part1;

    const encrypted = await encryptPart2({
      plaintext: params.part2Plaintext,
      recipientEncryption: doc.publicKeys.encryption,
      messageId,
      from: this.discoveryUrl,
      to: doc.id,
    });

    const deposit = await paymentMethod.lockDeposit({
      sender: this.discoveryUrl,
      receiver: doc.id,
      amount: doc.deposit.amount,
      currency: doc.deposit.currency,
      messageId,
    });

    const unsigned = {
      version: PROTOCOL_VERSION,
      id: messageId,
      from: this.discoveryUrl,
      to: doc.id,
      timestamp: new Date(this.now()).toISOString(),
      mode: "atomic-reveal" as const,
      part1: part1Payload,
      part2: encrypted.part2,
      payment: {
        method: paymentMethod.id,
        depositId: deposit.depositId,
        amount: deposit.amount,
        currency: deposit.currency,
      },
    };

    const envelope = await signEnvelope(unsigned, this.identity) as AtomicRevealEnvelope;

    const postRes = await fetch(doc.inbox, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    });
    const initialReceipt = await postRes.json() as Receipt;

    const result: AtomicRevealSendResult = {
      httpStatus: postRes.status,
      initialReceipt,
      envelope,
      depositId: deposit.depositId,
      secretKeyHex: encrypted.secretKeyHex,
      secretHash: encrypted.part2.secretHash,
    };

    if (
      (params.autoReveal ?? true) &&
      postRes.status === 202 &&
      initialReceipt.status === "awaiting_reveal" &&
      initialReceipt.refund
    ) {
      if (initialReceipt.refund.secretHash !== encrypted.part2.secretHash) {
        throw new Error("Conditional refund secretHash does not match encrypted Part 2");
      }

      await paymentMethod.claimConditionalRefund(
        initialReceipt.refund.refundId,
        encrypted.secretKey,
      );

      const revealRes = await fetch(
        `${doc.inbox}/${encodeURIComponent(messageId)}/reveal`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            refundId: initialReceipt.refund.refundId,
            secretKey: encrypted.secretKeyHex,
          }),
        },
      );
      result.httpStatus = revealRes.status;
      result.finalReceipt = await revealRes.json() as Receipt;
    }

    return result;
  }

  async send(params: {
    to: string;
    part1: Part1Preview;
    body: string;
    encryptPart1?: boolean;
    paymentMethodId?: string;
    messageId?: string;
  }): Promise<DirectSendResult | AtomicRevealSendResult> {
    const direct = await this.sendDirect({
      to: params.to,
      part1: params.part1,
      body: params.body,
      encryptPart1: params.encryptPart1,
      messageId: params.messageId,
    });
    if (direct.httpStatus !== 402) {
      return direct;
    }
    return await this.sendAtomicReveal({
      to: params.to,
      part1: params.part1,
      part2Plaintext: params.body,
      encryptPart1: params.encryptPart1,
      paymentMethodId: params.paymentMethodId,
      messageId: params.messageId,
      autoReveal: true,
    });
  }
}
