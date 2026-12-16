import { bytesToHex, hexToBytes, sha256Hex } from "./crypto.ts";
import type { PaymentMethodOffer } from "./types.ts";

export type DepositStatus =
  | "locked"
  | "refund_pending"
  | "refunded"
  | "claimed";

export type ConditionalRefundStatus =
  | "pending"
  | "claimed"
  | "expired";

export interface LockDepositParams {
  depositId?: string;
  sender: string;
  receiver: string;
  amount: string;
  currency: string;
  messageId: string;
}

export interface DepositRecord {
  depositId: string;
  method: string;
  sender: string;
  receiver: string;
  amount: string;
  currency: string;
  messageId: string;
  status: DepositStatus;
  createdAt: number;
  updatedAt: number;
}

export interface ConditionalRefundRecord {
  refundId: string;
  method: string;
  depositId: string;
  secretHash: string;
  expiresAt: number;
  status: ConditionalRefundStatus;
  revealedSecretHex?: string;
  createdAt: number;
  settledAt?: number;
}

export interface PaymentMethod {
  readonly id: string;
  describeOffer(): PaymentMethodOffer;
  lockDeposit(params: LockDepositParams): Promise<DepositRecord>;
  claimDeposit(depositId: string): Promise<DepositRecord>;
  createConditionalRefund(
    depositId: string,
    secretHash: string,
    expiresAt: number,
  ): Promise<ConditionalRefundRecord>;
  claimConditionalRefund(
    refundId: string,
    secretKey: Uint8Array | string,
  ): Promise<ConditionalRefundRecord>;
  expireConditionalRefund(refundId: string): Promise<ConditionalRefundRecord>;
  getDeposit(depositId: string): Promise<DepositRecord | undefined>;
  getConditionalRefund(refundId: string): Promise<ConditionalRefundRecord | undefined>;
}

const SCALE = 1_000_000n;

export function parseAmountUnits(amount: string): bigint {
  const trimmed = amount.trim();
  if (!/^\d+(\.\d{1,6})?$/.test(trimmed)) {
    throw new Error(`Invalid decimal amount: "${amount}"`);
  }
  const [whole, frac = ""] = trimmed.split(".");
  return BigInt(whole) * SCALE + BigInt(frac.padEnd(6, "0"));
}

export function formatAmountUnits(units: bigint, decimals = 2): string {
  const negative = units < 0n;
  const abs = negative ? -units : units;
  const whole = abs / SCALE;
  const frac = (abs % SCALE).toString().padStart(6, "0").slice(0, decimals);
  return `${negative ? "-" : ""}${whole.toString()}.${frac}`;
}

export class PaymentError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "PaymentError";
    this.code = code;
  }
}

export interface MockPaymentMethodOptions {
  now?: () => number;
  initialBalances?: Record<string, string>;
}

/**
 * In-memory hashlock escrow payment method for local development and tests.
 */
export class MockPaymentMethod implements PaymentMethod {
  readonly id = "mock";
  private readonly now: () => number;
  private readonly balances = new Map<string, bigint>();
  private readonly deposits = new Map<string, DepositRecord>();
  private readonly refunds = new Map<string, ConditionalRefundRecord>();
  private seq = 0;

  constructor(options: MockPaymentMethodOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    if (options.initialBalances) {
      for (const [account, amount] of Object.entries(options.initialBalances)) {
        this.balances.set(account, parseAmountUnits(amount));
      }
    }
  }

  describeOffer(): PaymentMethodOffer {
    return {
      id: this.id,
      details: {
        mode: "in-memory-hashlock",
      },
    };
  }

  credit(account: string, amount: string): void {
    const current = this.balances.get(account) ?? 0n;
    this.balances.set(account, current + parseAmountUnits(amount));
  }

  getBalanceUnits(account: string): bigint {
    return this.balances.get(account) ?? 0n;
  }

  getBalance(account: string, decimals = 2): string {
    return formatAmountUnits(this.getBalanceUnits(account), decimals);
  }

  async lockDeposit(params: LockDepositParams): Promise<DepositRecord> {
    const units = parseAmountUnits(params.amount);
    if (units <= 0n) {
      throw new PaymentError("INVALID_AMOUNT", "Deposit amount must be positive");
    }

    const senderBalance = this.balances.get(params.sender) ?? 0n;
    if (senderBalance < units) {
      throw new PaymentError(
        "INSUFFICIENT_FUNDS",
        `Account ${params.sender} has insufficient balance (${formatAmountUnits(senderBalance)} < ${params.amount})`,
      );
    }

    const depositId = params.depositId ?? `dep_mock_${++this.seq}`;
    if (this.deposits.has(depositId)) {
      throw new PaymentError("DUPLICATE_DEPOSIT", `Deposit ${depositId} already exists`);
    }

    this.balances.set(params.sender, senderBalance - units);
    const ts = this.now();
    const record: DepositRecord = {
      depositId,
      method: this.id,
      sender: params.sender,
      receiver: params.receiver,
      amount: params.amount,
      currency: params.currency,
      messageId: params.messageId,
      status: "locked",
      createdAt: ts,
      updatedAt: ts,
    };
    this.deposits.set(depositId, record);
    return { ...record };
  }

  async claimDeposit(depositId: string): Promise<DepositRecord> {
    const record = this.deposits.get(depositId);
    if (!record) {
      throw new PaymentError("DEPOSIT_NOT_FOUND", `Deposit ${depositId} not found`);
    }
    if (record.status !== "locked") {
      throw new PaymentError(
        "INVALID_STATE",
        `Deposit ${depositId} cannot be claimed in state "${record.status}"`,
      );
    }

    const units = parseAmountUnits(record.amount);
    const receiverBalance = this.balances.get(record.receiver) ?? 0n;
    this.balances.set(record.receiver, receiverBalance + units);

    record.status = "claimed";
    record.updatedAt = this.now();
    return { ...record };
  }

  async createConditionalRefund(
    depositId: string,
    secretHash: string,
    expiresAt: number,
  ): Promise<ConditionalRefundRecord> {
    const record = this.deposits.get(depositId);
    if (!record) {
      throw new PaymentError("DEPOSIT_NOT_FOUND", `Deposit ${depositId} not found`);
    }
    if (record.status !== "locked") {
      throw new PaymentError(
        "INVALID_STATE",
        `Cannot create conditional refund for deposit ${depositId} in state "${record.status}"`,
      );
    }

    const normalizedHash = secretHash.toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normalizedHash)) {
      throw new PaymentError(
        "INVALID_SECRET_HASH",
        "secretHash must be a 64-character lowercase SHA-256 hex digest",
      );
    }

    const ts = this.now();
    if (expiresAt <= ts) {
      throw new PaymentError("INVALID_EXPIRY", "expiresAt must be in the future");
    }

    record.status = "refund_pending";
    record.updatedAt = ts;

    const refundId = `ref_mock_${++this.seq}`;
    const refund: ConditionalRefundRecord = {
      refundId,
      method: this.id,
      depositId,
      secretHash: normalizedHash,
      expiresAt,
      status: "pending",
      createdAt: ts,
    };
    this.refunds.set(refundId, refund);
    return { ...refund };
  }

  async claimConditionalRefund(
    refundId: string,
    secretKey: Uint8Array | string,
  ): Promise<ConditionalRefundRecord> {
    const refund = this.refunds.get(refundId);
    if (!refund) {
      throw new PaymentError("REFUND_NOT_FOUND", `Conditional refund ${refundId} not found`);
    }
    if (refund.status !== "pending") {
      throw new PaymentError(
        "INVALID_STATE",
        `Conditional refund ${refundId} is already "${refund.status}"`,
      );
    }

    const ts = this.now();
    if (ts >= refund.expiresAt) {
      throw new PaymentError(
        "REFUND_EXPIRED",
        `Conditional refund ${refundId} expired at ${new Date(refund.expiresAt).toISOString()}`,
      );
    }

    const keyBytes = typeof secretKey === "string" ? hexToBytes(secretKey) : secretKey;
    if (keyBytes.byteLength !== 32) {
      throw new PaymentError("INVALID_SECRET_KEY", "secretKey must be 32 bytes");
    }

    const computedHash = await sha256Hex(keyBytes);
    if (computedHash !== refund.secretHash) {
      throw new PaymentError("HASH_MISMATCH", "SHA-256(secretKey) does not match secretHash");
    }

    const deposit = this.deposits.get(refund.depositId);
    if (!deposit || deposit.status !== "refund_pending") {
      throw new PaymentError("INVALID_STATE", `Deposit ${refund.depositId} is not awaiting refund`);
    }

    const units = parseAmountUnits(deposit.amount);
    const senderBalance = this.balances.get(deposit.sender) ?? 0n;
    this.balances.set(deposit.sender, senderBalance + units);

    deposit.status = "refunded";
    deposit.updatedAt = ts;

    refund.status = "claimed";
    refund.revealedSecretHex = bytesToHex(keyBytes);
    refund.settledAt = ts;
    return { ...refund };
  }

  async expireConditionalRefund(refundId: string): Promise<ConditionalRefundRecord> {
    const refund = this.refunds.get(refundId);
    if (!refund) {
      throw new PaymentError("REFUND_NOT_FOUND", `Conditional refund ${refundId} not found`);
    }
    if (refund.status !== "pending") {
      throw new PaymentError(
        "INVALID_STATE",
        `Conditional refund ${refundId} cannot expire in state "${refund.status}"`,
      );
    }

    const ts = this.now();
    if (ts < refund.expiresAt) {
      throw new PaymentError(
        "NOT_YET_EXPIRED",
        `Conditional refund ${refundId} does not expire until ${new Date(refund.expiresAt).toISOString()}`,
      );
    }

    const deposit = this.deposits.get(refund.depositId);
    if (!deposit || deposit.status !== "refund_pending") {
      throw new PaymentError("INVALID_STATE", `Deposit ${refund.depositId} is not awaiting refund`);
    }

    const units = parseAmountUnits(deposit.amount);
    const receiverBalance = this.balances.get(deposit.receiver) ?? 0n;
    this.balances.set(deposit.receiver, receiverBalance + units);

    deposit.status = "claimed";
    deposit.updatedAt = ts;

    refund.status = "expired";
    refund.settledAt = ts;
    return { ...refund };
  }

  async getDeposit(depositId: string): Promise<DepositRecord | undefined> {
    const record = this.deposits.get(depositId);
    return record ? { ...record } : undefined;
  }

  async getConditionalRefund(refundId: string): Promise<ConditionalRefundRecord | undefined> {
    const refund = this.refunds.get(refundId);
    return refund ? { ...refund } : undefined;
  }
}

export interface LightningHtlcConfig {
  network: "mainnet" | "testnet" | "signet" | "regtest";
  nodePubkey: string;
  rpcEndpoint?: string;
}

/**
 * Typed profile stub for the `lightning-htlc` payment method.
 *
 * Mapping to Lightning Network HTLCs:
 * - lockDeposit: sender pays receiver's deposit invoice (BOLT-11 or hold invoice).
 * - claimDeposit: receiver settles/retains the deposit invoice when Part 1 is rejected.
 * - createConditionalRefund: receiver routes an HTLC (paying a sender BOLT-11 invoice
 *   or keysend-equivalent HTLC) locked to payment_hash = H with CLTV expiry <= expiresAt.
 * - claimConditionalRefund: sender settles the incoming refund HTLC by revealing preimage K.
 *   Lightning guarantees the receiver receives K as proof of payment.
 * - expireConditionalRefund: if the sender does not reveal K before CLTV expiry, the HTLC
 *   times out and funds remain with the receiver.
 */
export class LightningHtlcPaymentMethod implements PaymentMethod {
  readonly id = "lightning-htlc";
  readonly config: LightningHtlcConfig;

  constructor(config: LightningHtlcConfig) {
    this.config = config;
  }

  describeOffer(): PaymentMethodOffer {
    return {
      id: this.id,
      details: {
        network: this.config.network,
        nodePubkey: this.config.nodePubkey,
      },
    };
  }

  async lockDeposit(_params: LockDepositParams): Promise<DepositRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "lightning-htlc is a v0.1 profile stub; bind to an LND/CLN/LDK node adapter for live settlement.",
    );
  }

  async claimDeposit(_depositId: string): Promise<DepositRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "lightning-htlc is a v0.1 profile stub; settle hold invoice or retain settled deposit via Lightning node.",
    );
  }

  async createConditionalRefund(
    _depositId: string,
    _secretHash: string,
    _expiresAt: number,
  ): Promise<ConditionalRefundRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "lightning-htlc is a v0.1 profile stub; dispatch HTLC locked to secretHash (payment_hash) via Lightning node.",
    );
  }

  async claimConditionalRefund(
    _refundId: string,
    _secretKey: Uint8Array | string,
  ): Promise<ConditionalRefundRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "lightning-htlc is a v0.1 profile stub; settle incoming HTLC by revealing preimage K via Lightning node.",
    );
  }

  async expireConditionalRefund(_refundId: string): Promise<ConditionalRefundRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "lightning-htlc is a v0.1 profile stub; HTLC expires automatically at CLTV timeout and reverts to receiver.",
    );
  }

  async getDeposit(_depositId: string): Promise<DepositRecord | undefined> {
    return undefined;
  }

  async getConditionalRefund(_refundId: string): Promise<ConditionalRefundRecord | undefined> {
    return undefined;
  }
}

export interface X402HashlockConfig {
  chain: "base" | "base-sepolia";
  asset: "USDC";
  escrowContract: string;
  recipientAddress: string;
  rpcUrl?: string;
}

/**
 * Typed profile stub for the `x402-hashlock` payment method (HTTP 402 + USDC on Base).
 *
 * Mapping to an on-chain USDC hashlock escrow contract on Base:
 * - lockDeposit: sender submits an HTTP 402 payment authorization (EIP-3009 transferWithAuthorization)
 *   funding `escrow.deposit(depositId, receiver, amount)` in USDC.
 * - claimDeposit: receiver calls `escrow.claimDeposit(depositId)` after rejecting Part 1.
 * - createConditionalRefund: receiver calls `escrow.lockRefund(depositId, secretHash, expiresAt)`,
 *   locking the deposit so only `sha256(K) == secretHash` before `expiresAt` refunds the sender.
 * - claimConditionalRefund: sender calls `escrow.claimRefund(refundId, K)`, which verifies
 *   `sha256(K) == secretHash`, transfers USDC back to sender, and emits `RefundClaimed(refundId, K)`.
 * - expireConditionalRefund: after `block.timestamp >= expiresAt`, receiver calls
 *   `escrow.expireRefund(refundId)` to claim the deposit.
 */
export class X402HashlockPaymentMethod implements PaymentMethod {
  readonly id = "x402-hashlock";
  readonly config: X402HashlockConfig;

  constructor(config: X402HashlockConfig) {
    this.config = config;
  }

  describeOffer(): PaymentMethodOffer {
    return {
      id: this.id,
      details: {
        chain: this.config.chain,
        asset: this.config.asset,
        escrowContract: this.config.escrowContract,
        recipientAddress: this.config.recipientAddress,
      },
    };
  }

  async lockDeposit(_params: LockDepositParams): Promise<DepositRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "x402-hashlock is a v0.1 profile stub; bind to a Base JSON-RPC signer and USDC hashlock escrow contract.",
    );
  }

  async claimDeposit(_depositId: string): Promise<DepositRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "x402-hashlock is a v0.1 profile stub; invoke escrow.claimDeposit(depositId) on Base.",
    );
  }

  async createConditionalRefund(
    _depositId: string,
    _secretHash: string,
    _expiresAt: number,
  ): Promise<ConditionalRefundRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "x402-hashlock is a v0.1 profile stub; invoke escrow.lockRefund(depositId, secretHash, expiresAt) on Base.",
    );
  }

  async claimConditionalRefund(
    _refundId: string,
    _secretKey: Uint8Array | string,
  ): Promise<ConditionalRefundRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "x402-hashlock is a v0.1 profile stub; invoke escrow.claimRefund(refundId, secretKey) on Base.",
    );
  }

  async expireConditionalRefund(_refundId: string): Promise<ConditionalRefundRecord> {
    throw new PaymentError(
      "NOT_IMPLEMENTED",
      "x402-hashlock is a v0.1 profile stub; invoke escrow.expireRefund(refundId) after expiresAt on Base.",
    );
  }

  async getDeposit(_depositId: string): Promise<DepositRecord | undefined> {
    return undefined;
  }

  async getConditionalRefund(_refundId: string): Promise<ConditionalRefundRecord | undefined> {
    return undefined;
  }
}
