import type { EncryptedPart2, Envelope, UnsignedEnvelope } from "./types.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export interface Ed25519Identity {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyString: string;
}

export interface EncryptedPart2Bundle {
  secretKey: Uint8Array;
  secretKeyHex: string;
  part2: EncryptedPart2;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new Error("Invalid base64url encoding");
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const bytes = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const raw = typeof data === "string" ? textEncoder.encode(data) : data;
  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(raw);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return bytesToHex(new Uint8Array(digest));
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(bytes);
  return bytes;
}

export async function generateEd25519Identity(): Promise<Ed25519Identity> {
  const keyPair = await crypto.subtle.generateKey(
    "Ed25519",
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const rawPublic = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    publicKeyString: `ed25519:${bytesToBase64Url(rawPublic)}`,
  };
}

export async function importEd25519PublicKey(publicKeyString: string): Promise<CryptoKey> {
  if (!publicKeyString.startsWith("ed25519:")) {
    throw new Error("Public key must start with 'ed25519:'");
  }
  const raw = base64UrlToBytes(publicKeyString.slice("ed25519:".length));
  if (raw.byteLength !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, got ${raw.byteLength} bytes`);
  }
  return await crypto.subtle.importKey("raw", raw, "Ed25519", true, ["verify"]);
}

export function buildPart2Aad(params: {
  messageId: string;
  from: string;
  to: string;
  secretHash: string;
}): Uint8Array<ArrayBuffer> {
  const text = [
    "postmodern-v0.1:part2",
    params.messageId,
    params.from,
    params.to,
    params.secretHash,
  ].join("\n");
  const encoded = textEncoder.encode(text);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

export async function encryptPart2(params: {
  plaintext: string;
  messageId: string;
  from: string;
  to: string;
  secretKey?: Uint8Array;
  iv?: Uint8Array;
}): Promise<EncryptedPart2Bundle> {
  const keySource = params.secretKey ?? randomBytes(32);
  if (keySource.byteLength !== 32) {
    throw new Error(`AES-256-GCM key must be 32 bytes, got ${keySource.byteLength}`);
  }
  const secretKey = new Uint8Array(new ArrayBuffer(32));
  secretKey.set(keySource);

  const ivSource = params.iv ?? randomBytes(12);
  if (ivSource.byteLength !== 12) {
    throw new Error(`AES-256-GCM IV must be 12 bytes, got ${ivSource.byteLength}`);
  }
  const iv = new Uint8Array(new ArrayBuffer(12));
  iv.set(ivSource);

  const secretHash = await sha256Hex(secretKey);
  const aad = buildPart2Aad({
    messageId: params.messageId,
    from: params.from,
    to: params.to,
    secretHash,
  });

  const aesKey = await crypto.subtle.importKey(
    "raw",
    secretKey,
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );

  const plaintextBytes = textEncoder.encode(params.plaintext);
  const ptCopy = new Uint8Array(new ArrayBuffer(plaintextBytes.byteLength));
  ptCopy.set(plaintextBytes);

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    aesKey,
    ptCopy,
  );

  return {
    secretKey,
    secretKeyHex: bytesToHex(secretKey),
    part2: {
      algorithm: "aes-256-gcm",
      iv: bytesToBase64Url(iv),
      ciphertext: bytesToBase64Url(new Uint8Array(encrypted)),
      secretHash,
    },
  };
}

export async function decryptPart2(params: {
  part2: EncryptedPart2;
  secretKey: Uint8Array | string;
  messageId: string;
  from: string;
  to: string;
}): Promise<string> {
  if (params.part2.algorithm !== "aes-256-gcm") {
    throw new Error(`Unsupported Part 2 algorithm: ${params.part2.algorithm}`);
  }

  const rawKey = typeof params.secretKey === "string"
    ? hexToBytes(params.secretKey)
    : params.secretKey;
  if (rawKey.byteLength !== 32) {
    throw new Error(`AES-256-GCM key must be 32 bytes, got ${rawKey.byteLength}`);
  }
  const keyCopy = new Uint8Array(new ArrayBuffer(32));
  keyCopy.set(rawKey);

  const computedHash = await sha256Hex(keyCopy);
  if (computedHash !== params.part2.secretHash.toLowerCase()) {
    throw new Error("Secret key does not match part2.secretHash");
  }

  const iv = base64UrlToBytes(params.part2.iv);
  if (iv.byteLength !== 12) {
    throw new Error(`AES-256-GCM IV must be 12 bytes, got ${iv.byteLength}`);
  }

  const ciphertext = base64UrlToBytes(params.part2.ciphertext);
  const aad = buildPart2Aad({
    messageId: params.messageId,
    from: params.from,
    to: params.to,
    secretHash: params.part2.secretHash.toLowerCase(),
  });

  const aesKey = await crypto.subtle.importKey(
    "raw",
    keyCopy,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    aesKey,
    ciphertext,
  );

  return textDecoder.decode(decrypted);
}

export async function canonicalEnvelopeSigningInput(
  envelope: UnsignedEnvelope | Envelope,
): Promise<Uint8Array<ArrayBuffer>> {
  const canonicalPart1 = JSON.stringify({
    subject: envelope.part1.subject,
    summary: envelope.part1.summary,
    senderName: envelope.part1.senderName ?? "",
  });
  const part1Hash = await sha256Hex(canonicalPart1);

  let bodyLine = "body:";
  let part2Line = "part2:";
  let paymentLine = "payment:";

  if (envelope.mode === "direct") {
    const bodyHash = await sha256Hex(envelope.body);
    bodyLine = `body:${bodyHash}`;
  } else {
    const ctHash = await sha256Hex(envelope.part2.ciphertext);
    part2Line = `part2:${envelope.part2.algorithm}:${envelope.part2.iv}:${envelope.part2.secretHash}:${ctHash}`;
    paymentLine =
      `payment:${envelope.payment.method}:${envelope.payment.depositId}:${envelope.payment.amount}:${envelope.payment.currency}`;
  }

  const canonical = [
    "postmodern-v0.1:envelope",
    `id:${envelope.id}`,
    `from:${envelope.from}`,
    `to:${envelope.to}`,
    `timestamp:${envelope.timestamp}`,
    `mode:${envelope.mode}`,
    `part1:${part1Hash}`,
    bodyLine,
    part2Line,
    paymentLine,
  ].join("\n");

  const encoded = textEncoder.encode(canonical);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

export async function signEnvelope(
  envelope: UnsignedEnvelope,
  privateKey: CryptoKey,
): Promise<Envelope> {
  const signingInput = await canonicalEnvelopeSigningInput(envelope);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, signingInput));
  return {
    ...envelope,
    signature: `ed25519:${bytesToBase64Url(sig)}`,
  } as Envelope;
}

export async function verifyEnvelopeSignature(
  envelope: Envelope,
  publicKeyString: string,
): Promise<boolean> {
  if (!envelope.signature || !envelope.signature.startsWith("ed25519:")) {
    return false;
  }
  try {
    const publicKey = await importEd25519PublicKey(publicKeyString);
    const sigBytes = base64UrlToBytes(envelope.signature.slice("ed25519:".length));
    if (sigBytes.byteLength !== 64) {
      return false;
    }
    const signingInput = await canonicalEnvelopeSigningInput(envelope);
    return await crypto.subtle.verify("Ed25519", publicKey, sigBytes, signingInput);
  } catch {
    return false;
  }
}
