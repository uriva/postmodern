export const PROTOCOL_VERSION = "0.1" as const;

export type ProtocolVersion = typeof PROTOCOL_VERSION;

export const SIGNING_SUITE = "ed25519+ml-dsa-65" as const;
export const ENCRYPTION_SUITE = "x25519+ml-kem-768" as const;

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

export interface WellKnownPublicKeys {
  signing: {
    suite: typeof SIGNING_SUITE;
    ed25519: string;
    mlDsa65: string;
  };
  encryption: {
    suite: typeof ENCRYPTION_SUITE;
    x25519: string;
    mlKem768: string;
  };
}

export interface WellKnownDocument {
  version: ProtocolVersion;
  id: string;
  inbox: string;
  publicKeys: WellKnownPublicKeys;
  deposit: DepositTerms;
}

export interface PlaintextPart1 {
  encrypted?: false;
  subject: string;
  summary: string;
  senderName?: string;
}

export interface EncryptedPart1 {
  encrypted: true;
  suite: typeof ENCRYPTION_SUITE;
  algorithm: "aes-256-gcm";
  x25519EphemeralPublicKey: string;
  mlKem768Ciphertext: string;
  iv: string;
  ciphertext: string;
}

export type Part1Payload = PlaintextPart1 | EncryptedPart1;

export interface Part1Preview {
  subject: string;
  summary: string;
  senderName?: string;
}

export interface EncryptedPart2 {
  suite: typeof ENCRYPTION_SUITE;
  algorithm: "aes-256-gcm";
  x25519EphemeralPublicKey: string;
  mlKem768Ciphertext: string;
  iv: string;
  ciphertext: string;
  secretHash: string;
}

export interface HybridSignature {
  suite: typeof SIGNING_SUITE;
  ed25519: string;
  mlDsa65: string;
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
  part1: Part1Payload;
  signature: HybridSignature;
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
