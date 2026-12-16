export const PROTOCOL_VERSION = "0.1" as const;

export type ProtocolVersion = typeof PROTOCOL_VERSION;

export interface PaymentMethodOffer {
  id: string;
  details?: Record<string, unknown>;
}

export interface DepositTerms {
  amount: string;
  currency: string;
  expirySeconds: number;
  paymentMethods: PaymentMethodOffer[];
}

export interface WellKnownDocument {
  version: ProtocolVersion;
  id: string;
  inbox: string;
  publicKey: string;
  deposit: DepositTerms;
}

export interface Part1Preview {
  subject: string;
  summary: string;
  senderName?: string;
}

export interface EncryptedPart2 {
  algorithm: "aes-256-gcm";
  iv: string;
  ciphertext: string;
  secretHash: string;
}

export interface PaymentProof {
  method: string;
  depositId: string;
  amount: string;
  currency: string;
}

export interface BaseEnvelope {
  version: ProtocolVersion;
  id: string;
  from: string;
  to: string;
  timestamp: string;
  part1: Part1Preview;
  signature: string;
}

export interface DirectEnvelope extends BaseEnvelope {
  mode: "direct";
  body: string;
}

export interface AtomicRevealEnvelope extends BaseEnvelope {
  mode: "atomic-reveal";
  part2: EncryptedPart2;
  payment: PaymentProof;
}

export type Envelope = DirectEnvelope | AtomicRevealEnvelope;

export type UnsignedEnvelope =
  | Omit<DirectEnvelope, "signature">
  | Omit<AtomicRevealEnvelope, "signature">;

export type MessageStatus =
  | "payment_required"
  | "awaiting_reveal"
  | "delivered"
  | "rejected"
  | "expired"
  | "decrypt_failed";

export type DepositDisposition =
  | "none"
  | "refund_pending"
  | "refunded_to_sender"
  | "claimed_by_receiver";

export interface RefundDetails {
  refundId: string;
  method: string;
  depositId: string;
  secretHash: string;
  expiresAt: string;
}

export interface Receipt {
  version: ProtocolVersion;
  messageId: string;
  status: MessageStatus;
  timestamp: string;
  depositDisposition: DepositDisposition;
  refund?: RefundDetails;
  paymentTerms?: DepositTerms;
  reason?: string;
}

export interface RevealRequest {
  refundId: string;
  secretKey?: string;
}
