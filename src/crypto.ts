import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ENCRYPTION_SUITE, SIGNING_SUITE } from "./types.ts";
import type {
  EncryptedPart1,
  EncryptedPart2,
  Envelope,
  HybridSignature,
  Part1Payload,
  Part1Preview,
  UnsignedEnvelope,
  WellKnownPublicKeys,
} from "./types.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// PKCS#8 v1 wrappers for 32-byte raw OKP seeds (RFC 8410).
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

export interface PostmodernIdentity {
  signing: {
    ed25519: {
      publicKey: CryptoKey;
      privateKey: CryptoKey;
      publicKeyString: string;
    };
    mlDsa65: {
      publicKey: Uint8Array<ArrayBuffer>;
      secretKey: Uint8Array<ArrayBuffer>;
      publicKeyString: string;
    };
  };
  encryption: {
    x25519: {
      publicKey: CryptoKey;
      privateKey: CryptoKey;
      publicKeyString: string;
    };
    mlKem768: {
      publicKey: Uint8Array<ArrayBuffer>;
      secretKey: Uint8Array<ArrayBuffer>;
      publicKeyString: string;
    };
  };
  publicKeys: WellKnownPublicKeys;
}

export interface PrivateKeyFile {
  version: "0.1";
  id?: string;
  inbox?: string;
  signing: {
    suite: typeof SIGNING_SUITE;
    ed25519PublicKey: string;
    ed25519PrivateKeyPkcs8: string;
    mlDsa65PublicKey: string;
    mlDsa65SecretKey: string;
  };
  encryption: {
    suite: typeof ENCRYPTION_SUITE;
    x25519PublicKey: string;
    x25519PrivateKeyPkcs8: string;
    mlKem768PublicKey: string;
    mlKem768SecretKey: string;
  };
}

export interface GenerateIdentityOptions {
  ed25519Seed?: Uint8Array;
  mlDsa65Seed?: Uint8Array;
  x25519Seed?: Uint8Array;
  mlKem768Seed?: Uint8Array;
}

export interface EncryptedPart2Bundle {
  secretKey: Uint8Array<ArrayBuffer>;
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

function toArrayBufferCopy(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

function encodeUtf8(text: string): Uint8Array<ArrayBuffer> {
  return toArrayBufferCopy(textEncoder.encode(text));
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function stripPrefix(value: string, prefix: string, label: string): Uint8Array<ArrayBuffer> {
  if (!value.startsWith(prefix)) {
    throw new Error(`${label} must start with '${prefix}'`);
  }
  return base64UrlToBytes(value.slice(prefix.length));
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const raw = typeof data === "string" ? textEncoder.encode(data) : data;
  const copy = toArrayBufferCopy(raw);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return bytesToHex(new Uint8Array(digest));
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(bytes);
  return bytes;
}

async function importOkpFromSeed(
  seed: Uint8Array,
  prefix: Uint8Array,
  algorithm: "Ed25519" | { name: "X25519" },
  usages: KeyUsage[],
): Promise<CryptoKey> {
  if (seed.byteLength !== 32) {
    throw new Error(`Expected 32-byte seed, got ${seed.byteLength} bytes`);
  }
  const pkcs8 = concatBytes(prefix, seed);
  return await crypto.subtle.importKey("pkcs8", pkcs8, algorithm, true, usages);
}

async function deriveOkpPublicKeyFromPrivate(privateKey: CryptoKey): Promise<CryptoKey> {
  const jwk = await crypto.subtle.exportKey("jwk", privateKey);
  const pubJwk: JsonWebKey = {
    kty: jwk.kty,
    crv: jwk.crv,
    x: jwk.x,
    ext: true,
  };
  const algo = jwk.crv === "Ed25519" ? "Ed25519" : { name: "X25519" };
  const usages: KeyUsage[] = jwk.crv === "Ed25519" ? ["verify"] : [];
  return await crypto.subtle.importKey("jwk", pubJwk, algo, true, usages);
}

export async function generateIdentity(
  options: GenerateIdentityOptions = {},
): Promise<PostmodernIdentity> {
  let edPublicKey: CryptoKey;
  let edPrivateKey: CryptoKey;
  if (options.ed25519Seed) {
    edPrivateKey = await importOkpFromSeed(options.ed25519Seed, ED25519_PKCS8_PREFIX, "Ed25519", ["sign"]);
    edPublicKey = await deriveOkpPublicKeyFromPrivate(edPrivateKey);
  } else {
    const edPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]) as CryptoKeyPair;
    edPublicKey = edPair.publicKey;
    edPrivateKey = edPair.privateKey;
  }
  const edRawPub = new Uint8Array(await crypto.subtle.exportKey("raw", edPublicKey));
  const edPublicKeyString = `ed25519:${bytesToBase64Url(edRawPub)}`;

  const mlDsaKeys = options.mlDsa65Seed
    ? ml_dsa65.keygen(options.mlDsa65Seed)
    : ml_dsa65.keygen();
  const mlDsaPublicKey = toArrayBufferCopy(mlDsaKeys.publicKey);
  const mlDsaSecretKey = toArrayBufferCopy(mlDsaKeys.secretKey);
  const mlDsaPublicKeyString = `ml-dsa-65:${bytesToBase64Url(mlDsaPublicKey)}`;

  let xPublicKey: CryptoKey;
  let xPrivateKey: CryptoKey;
  if (options.x25519Seed) {
    xPrivateKey = await importOkpFromSeed(options.x25519Seed, X25519_PKCS8_PREFIX, { name: "X25519" }, ["deriveBits"]);
    xPublicKey = await deriveOkpPublicKeyFromPrivate(xPrivateKey);
  } else {
    const xPair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]) as CryptoKeyPair;
    xPublicKey = xPair.publicKey;
    xPrivateKey = xPair.privateKey;
  }
  const xRawPub = new Uint8Array(await crypto.subtle.exportKey("raw", xPublicKey));
  const xPublicKeyString = `x25519:${bytesToBase64Url(xRawPub)}`;

  const mlKemKeys = options.mlKem768Seed
    ? ml_kem768.keygen(options.mlKem768Seed)
    : ml_kem768.keygen();
  const mlKemPublicKey = toArrayBufferCopy(mlKemKeys.publicKey);
  const mlKemSecretKey = toArrayBufferCopy(mlKemKeys.secretKey);
  const mlKemPublicKeyString = `ml-kem-768:${bytesToBase64Url(mlKemPublicKey)}`;

  const publicKeys: WellKnownPublicKeys = {
    signing: {
      suite: SIGNING_SUITE,
      ed25519: edPublicKeyString,
      mlDsa65: mlDsaPublicKeyString,
    },
    encryption: {
      suite: ENCRYPTION_SUITE,
      x25519: xPublicKeyString,
      mlKem768: mlKemPublicKeyString,
    },
  };

  return {
    signing: {
      ed25519: {
        publicKey: edPublicKey,
        privateKey: edPrivateKey,
        publicKeyString: edPublicKeyString,
      },
      mlDsa65: {
        publicKey: mlDsaPublicKey,
        secretKey: mlDsaSecretKey,
        publicKeyString: mlDsaPublicKeyString,
      },
    },
    encryption: {
      x25519: {
        publicKey: xPublicKey,
        privateKey: xPrivateKey,
        publicKeyString: xPublicKeyString,
      },
      mlKem768: {
        publicKey: mlKemPublicKey,
        secretKey: mlKemSecretKey,
        publicKeyString: mlKemPublicKeyString,
      },
    },
    publicKeys,
  };
}

export function exportPublicKeys(identity: PostmodernIdentity): WellKnownPublicKeys {
  return {
    signing: { ...identity.publicKeys.signing },
    encryption: { ...identity.publicKeys.encryption },
  };
}

export async function exportPrivateKeyFile(
  identity: PostmodernIdentity,
  metadata?: { id?: string; inbox?: string },
): Promise<PrivateKeyFile> {
  const edPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", identity.signing.ed25519.privateKey));
  const xPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", identity.encryption.x25519.privateKey));

  return {
    version: "0.1",
    ...(metadata?.id ? { id: metadata.id } : {}),
    ...(metadata?.inbox ? { inbox: metadata.inbox } : {}),
    signing: {
      suite: SIGNING_SUITE,
      ed25519PublicKey: identity.signing.ed25519.publicKeyString,
      ed25519PrivateKeyPkcs8: `ed25519-pkcs8:${bytesToBase64Url(edPkcs8)}`,
      mlDsa65PublicKey: identity.signing.mlDsa65.publicKeyString,
      mlDsa65SecretKey: `ml-dsa-65-sk:${bytesToBase64Url(identity.signing.mlDsa65.secretKey)}`,
    },
    encryption: {
      suite: ENCRYPTION_SUITE,
      x25519PublicKey: identity.encryption.x25519.publicKeyString,
      x25519PrivateKeyPkcs8: `x25519-pkcs8:${bytesToBase64Url(xPkcs8)}`,
      mlKem768PublicKey: identity.encryption.mlKem768.publicKeyString,
      mlKem768SecretKey: `ml-kem-768-sk:${bytesToBase64Url(identity.encryption.mlKem768.secretKey)}`,
    },
  };
}

export async function importPrivateKeyFile(file: PrivateKeyFile): Promise<PostmodernIdentity> {
  if (file.version !== "0.1") {
    throw new Error(`Unsupported private key file version: ${String(file.version)}`);
  }
  if (file.signing.suite !== SIGNING_SUITE) {
    throw new Error(`Unsupported signing suite: ${file.signing.suite}`);
  }
  if (file.encryption.suite !== ENCRYPTION_SUITE) {
    throw new Error(`Unsupported encryption suite: ${file.encryption.suite}`);
  }

  const edPkcs8 = stripPrefix(file.signing.ed25519PrivateKeyPkcs8, "ed25519-pkcs8:", "ed25519PrivateKeyPkcs8");
  const edPrivateKey = await crypto.subtle.importKey("pkcs8", edPkcs8, "Ed25519", true, ["sign"]);
  const edPublicKey = await importEd25519PublicKey(file.signing.ed25519PublicKey);

  const mlDsaPublicKey = importMlDsa65PublicKey(file.signing.mlDsa65PublicKey);
  const mlDsaSecretKey = stripPrefix(file.signing.mlDsa65SecretKey, "ml-dsa-65-sk:", "mlDsa65SecretKey");
  if (mlDsaSecretKey.byteLength !== ml_dsa65.lengths.secretKey) {
    throw new Error(`Expected ${ml_dsa65.lengths.secretKey}-byte ML-DSA-65 secret key`);
  }

  const xPkcs8 = stripPrefix(file.encryption.x25519PrivateKeyPkcs8, "x25519-pkcs8:", "x25519PrivateKeyPkcs8");
  const xPrivateKey = await crypto.subtle.importKey("pkcs8", xPkcs8, { name: "X25519" }, true, ["deriveBits"]);
  const xPublicKey = await importX25519PublicKey(file.encryption.x25519PublicKey);

  const mlKemPublicKey = importMlKem768PublicKey(file.encryption.mlKem768PublicKey);
  const mlKemSecretKey = stripPrefix(file.encryption.mlKem768SecretKey, "ml-kem-768-sk:", "mlKem768SecretKey");
  if (mlKemSecretKey.byteLength !== ml_kem768.lengths.secretKey) {
    throw new Error(`Expected ${ml_kem768.lengths.secretKey}-byte ML-KEM-768 secret key`);
  }

  return {
    signing: {
      ed25519: {
        publicKey: edPublicKey,
        privateKey: edPrivateKey,
        publicKeyString: file.signing.ed25519PublicKey,
      },
      mlDsa65: {
        publicKey: mlDsaPublicKey,
        secretKey: mlDsaSecretKey,
        publicKeyString: file.signing.mlDsa65PublicKey,
      },
    },
    encryption: {
      x25519: {
        publicKey: xPublicKey,
        privateKey: xPrivateKey,
        publicKeyString: file.encryption.x25519PublicKey,
      },
      mlKem768: {
        publicKey: mlKemPublicKey,
        secretKey: mlKemSecretKey,
        publicKeyString: file.encryption.mlKem768PublicKey,
      },
    },
    publicKeys: {
      signing: {
        suite: SIGNING_SUITE,
        ed25519: file.signing.ed25519PublicKey,
        mlDsa65: file.signing.mlDsa65PublicKey,
      },
      encryption: {
        suite: ENCRYPTION_SUITE,
        x25519: file.encryption.x25519PublicKey,
        mlKem768: file.encryption.mlKem768PublicKey,
      },
    },
  };
}

export async function importEd25519PublicKey(publicKeyString: string): Promise<CryptoKey> {
  const raw = stripPrefix(publicKeyString, "ed25519:", "Ed25519 public key");
  if (raw.byteLength !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, got ${raw.byteLength} bytes`);
  }
  return await crypto.subtle.importKey("raw", raw, "Ed25519", true, ["verify"]);
}

export function importMlDsa65PublicKey(publicKeyString: string): Uint8Array<ArrayBuffer> {
  const raw = stripPrefix(publicKeyString, "ml-dsa-65:", "ML-DSA-65 public key");
  if (raw.byteLength !== ml_dsa65.lengths.publicKey) {
    throw new Error(`Expected ${ml_dsa65.lengths.publicKey}-byte ML-DSA-65 public key, got ${raw.byteLength} bytes`);
  }
  return raw;
}

export async function importX25519PublicKey(publicKeyString: string): Promise<CryptoKey> {
  const raw = stripPrefix(publicKeyString, "x25519:", "X25519 public key");
  if (raw.byteLength !== 32) {
    throw new Error(`Expected 32-byte X25519 public key, got ${raw.byteLength} bytes`);
  }
  return await crypto.subtle.importKey("raw", raw, { name: "X25519" }, true, []);
}

export function importMlKem768PublicKey(publicKeyString: string): Uint8Array<ArrayBuffer> {
  const raw = stripPrefix(publicKeyString, "ml-kem-768:", "ML-KEM-768 public key");
  if (raw.byteLength !== ml_kem768.lengths.publicKey) {
    throw new Error(`Expected ${ml_kem768.lengths.publicKey}-byte ML-KEM-768 public key, got ${raw.byteLength} bytes`);
  }
  return raw;
}

async function deriveHybridAesKey(params: {
  ssX25519: Uint8Array;
  ssMlKem768: Uint8Array;
  salt: string;
  info: string;
  extraIkm?: Uint8Array;
}): Promise<CryptoKey> {
  const ikm = params.extraIkm
    ? concatBytes(params.ssX25519, params.ssMlKem768, params.extraIkm)
    : concatBytes(params.ssX25519, params.ssMlKem768);
  const hkdfKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: encodeUtf8(params.salt),
      info: encodeUtf8(params.info),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function hybridKemEncapsulate(
  recipientEncryption: WellKnownPublicKeys["encryption"],
  options?: { ephemeralX25519Seed?: Uint8Array; mlKemMsgRand?: Uint8Array },
): Promise<{
  x25519EphemeralPublicKey: string;
  mlKem768Ciphertext: string;
  ssX25519: Uint8Array<ArrayBuffer>;
  ssMlKem768: Uint8Array<ArrayBuffer>;
}> {
  if (recipientEncryption.suite !== ENCRYPTION_SUITE) {
    throw new Error(`Unsupported recipient encryption suite: ${recipientEncryption.suite}`);
  }
  const recipientXPub = await importX25519PublicKey(recipientEncryption.x25519);
  const recipientMlKemPub = importMlKem768PublicKey(recipientEncryption.mlKem768);

  let ephXPriv: CryptoKey;
  let ephXPub: CryptoKey;
  if (options?.ephemeralX25519Seed) {
    ephXPriv = await importOkpFromSeed(
      options.ephemeralX25519Seed,
      X25519_PKCS8_PREFIX,
      { name: "X25519" },
      ["deriveBits"],
    );
    ephXPub = await deriveOkpPublicKeyFromPrivate(ephXPriv);
  } else {
    const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]) as CryptoKeyPair;
    ephXPriv = pair.privateKey;
    ephXPub = pair.publicKey;
  }

  const ephXRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephXPub));
  const ssX25519 = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "X25519", public: recipientXPub }, ephXPriv, 256),
  );

  const mlKemEnc = options?.mlKemMsgRand
    ? ml_kem768.encapsulate(recipientMlKemPub, options.mlKemMsgRand)
    : ml_kem768.encapsulate(recipientMlKemPub);

  return {
    x25519EphemeralPublicKey: `x25519:${bytesToBase64Url(ephXRaw)}`,
    mlKem768Ciphertext: `ml-kem-768-ct:${bytesToBase64Url(mlKemEnc.cipherText)}`,
    ssX25519: toArrayBufferCopy(ssX25519),
    ssMlKem768: toArrayBufferCopy(mlKemEnc.sharedSecret),
  };
}

async function hybridKemDecapsulate(params: {
  x25519EphemeralPublicKey: string;
  mlKem768Ciphertext: string;
  recipientIdentity: PostmodernIdentity;
}): Promise<{
  ssX25519: Uint8Array<ArrayBuffer>;
  ssMlKem768: Uint8Array<ArrayBuffer>;
}> {
  const ephXPub = await importX25519PublicKey(params.x25519EphemeralPublicKey);
  const ssX25519 = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "X25519", public: ephXPub },
      params.recipientIdentity.encryption.x25519.privateKey,
      256,
    ),
  );

  const ctBytes = stripPrefix(params.mlKem768Ciphertext, "ml-kem-768-ct:", "mlKem768Ciphertext");
  if (ctBytes.byteLength !== ml_kem768.lengths.cipherText) {
    throw new Error(`Expected ${ml_kem768.lengths.cipherText}-byte ML-KEM-768 ciphertext`);
  }
  const ssMlKem768 = ml_kem768.decapsulate(ctBytes, params.recipientIdentity.encryption.mlKem768.secretKey);

  return {
    ssX25519: toArrayBufferCopy(ssX25519),
    ssMlKem768: toArrayBufferCopy(ssMlKem768),
  };
}

export function buildPart1Aad(params: {
  messageId: string;
  from: string;
  to: string;
}): Uint8Array<ArrayBuffer> {
  return encodeUtf8([
    "postmodern-v0.1:part1",
    params.messageId,
    params.from,
    params.to,
  ].join("\n"));
}

export function buildPart2Aad(params: {
  messageId: string;
  from: string;
  to: string;
  secretHash: string;
}): Uint8Array<ArrayBuffer> {
  return encodeUtf8([
    "postmodern-v0.1:part2",
    params.messageId,
    params.from,
    params.to,
    params.secretHash,
  ].join("\n"));
}

export async function encryptPart1(params: {
  part1: Part1Preview;
  recipientEncryption: WellKnownPublicKeys["encryption"];
  messageId: string;
  from: string;
  to: string;
  iv?: Uint8Array;
  ephemeralX25519Seed?: Uint8Array;
  mlKemMsgRand?: Uint8Array;
}): Promise<EncryptedPart1> {
  const ivSource = params.iv ?? randomBytes(12);
  if (ivSource.byteLength !== 12) {
    throw new Error(`AES-256-GCM IV must be 12 bytes, got ${ivSource.byteLength}`);
  }
  const iv = toArrayBufferCopy(ivSource);

  const kem = await hybridKemEncapsulate(params.recipientEncryption, {
    ephemeralX25519Seed: params.ephemeralX25519Seed,
    mlKemMsgRand: params.mlKemMsgRand,
  });

  const aesKey = await deriveHybridAesKey({
    ssX25519: kem.ssX25519,
    ssMlKem768: kem.ssMlKem768,
    salt: params.messageId,
    info: "postmodern-v0.1-part1",
  });

  const aad = buildPart1Aad({
    messageId: params.messageId,
    from: params.from,
    to: params.to,
  });

  const plaintext = encodeUtf8(canonicalPart1Json(params.part1));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    aesKey,
    plaintext,
  );

  return {
    encrypted: true,
    suite: ENCRYPTION_SUITE,
    algorithm: "aes-256-gcm",
    x25519EphemeralPublicKey: kem.x25519EphemeralPublicKey,
    mlKem768Ciphertext: kem.mlKem768Ciphertext,
    iv: bytesToBase64Url(iv),
    ciphertext: bytesToBase64Url(new Uint8Array(encrypted)),
  };
}

export async function decryptPart1(params: {
  part1: EncryptedPart1;
  recipientIdentity: PostmodernIdentity;
  messageId: string;
  from: string;
  to: string;
}): Promise<Part1Preview> {
  if (params.part1.suite !== ENCRYPTION_SUITE) {
    throw new Error(`Unsupported Part 1 encryption suite: ${params.part1.suite}`);
  }
  if (params.part1.algorithm !== "aes-256-gcm") {
    throw new Error(`Unsupported Part 1 algorithm: ${params.part1.algorithm}`);
  }

  const iv = base64UrlToBytes(params.part1.iv);
  if (iv.byteLength !== 12) {
    throw new Error(`AES-256-GCM IV must be 12 bytes, got ${iv.byteLength}`);
  }

  const kem = await hybridKemDecapsulate({
    x25519EphemeralPublicKey: params.part1.x25519EphemeralPublicKey,
    mlKem768Ciphertext: params.part1.mlKem768Ciphertext,
    recipientIdentity: params.recipientIdentity,
  });

  const aesKey = await deriveHybridAesKey({
    ssX25519: kem.ssX25519,
    ssMlKem768: kem.ssMlKem768,
    salt: params.messageId,
    info: "postmodern-v0.1-part1",
  });

  const aad = buildPart1Aad({
    messageId: params.messageId,
    from: params.from,
    to: params.to,
  });

  const ciphertext = base64UrlToBytes(params.part1.ciphertext);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    aesKey,
    ciphertext,
  );

  const parsed = JSON.parse(textDecoder.decode(decrypted)) as Partial<Part1Preview>;
  if (!parsed || typeof parsed.subject !== "string" || typeof parsed.summary !== "string") {
    throw new Error("Decrypted Part 1 payload is missing subject or summary");
  }
  return {
    subject: parsed.subject,
    summary: parsed.summary,
    ...(parsed.senderName ? { senderName: parsed.senderName } : {}),
  };
}

export async function encryptPart2(params: {
  plaintext: string;
  recipientEncryption: WellKnownPublicKeys["encryption"];
  messageId: string;
  from: string;
  to: string;
  secretKey?: Uint8Array;
  iv?: Uint8Array;
  ephemeralX25519Seed?: Uint8Array;
  mlKemMsgRand?: Uint8Array;
}): Promise<EncryptedPart2Bundle> {
  const keySource = params.secretKey ?? randomBytes(32);
  if (keySource.byteLength !== 32) {
    throw new Error(`Preimage K must be 32 bytes, got ${keySource.byteLength}`);
  }
  const secretKey = toArrayBufferCopy(keySource);

  const ivSource = params.iv ?? randomBytes(12);
  if (ivSource.byteLength !== 12) {
    throw new Error(`AES-256-GCM IV must be 12 bytes, got ${ivSource.byteLength}`);
  }
  const iv = toArrayBufferCopy(ivSource);

  const secretHash = await sha256Hex(secretKey);
  const kem = await hybridKemEncapsulate(params.recipientEncryption, {
    ephemeralX25519Seed: params.ephemeralX25519Seed,
    mlKemMsgRand: params.mlKemMsgRand,
  });

  const aesKey = await deriveHybridAesKey({
    ssX25519: kem.ssX25519,
    ssMlKem768: kem.ssMlKem768,
    extraIkm: secretKey,
    salt: params.messageId,
    info: "postmodern-v0.1-part2",
  });

  const aad = buildPart2Aad({
    messageId: params.messageId,
    from: params.from,
    to: params.to,
    secretHash,
  });

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    aesKey,
    encodeUtf8(params.plaintext),
  );

  return {
    secretKey,
    secretKeyHex: bytesToHex(secretKey),
    part2: {
      suite: ENCRYPTION_SUITE,
      algorithm: "aes-256-gcm",
      x25519EphemeralPublicKey: kem.x25519EphemeralPublicKey,
      mlKem768Ciphertext: kem.mlKem768Ciphertext,
      iv: bytesToBase64Url(iv),
      ciphertext: bytesToBase64Url(new Uint8Array(encrypted)),
      secretHash,
    },
  };
}

export async function decryptPart2(params: {
  part2: EncryptedPart2;
  secretKey: Uint8Array | string;
  recipientIdentity: PostmodernIdentity;
  messageId: string;
  from: string;
  to: string;
}): Promise<string> {
  if (params.part2.suite !== ENCRYPTION_SUITE) {
    throw new Error(`Unsupported Part 2 encryption suite: ${params.part2.suite}`);
  }
  if (params.part2.algorithm !== "aes-256-gcm") {
    throw new Error(`Unsupported Part 2 algorithm: ${params.part2.algorithm}`);
  }

  const rawKey = typeof params.secretKey === "string"
    ? hexToBytes(params.secretKey)
    : params.secretKey;
  if (rawKey.byteLength !== 32) {
    throw new Error(`Preimage K must be 32 bytes, got ${rawKey.byteLength}`);
  }
  const keyCopy = toArrayBufferCopy(rawKey);

  const computedHash = await sha256Hex(keyCopy);
  if (computedHash !== params.part2.secretHash.toLowerCase()) {
    throw new Error("Secret key K does not match part2.secretHash");
  }

  const iv = base64UrlToBytes(params.part2.iv);
  if (iv.byteLength !== 12) {
    throw new Error(`AES-256-GCM IV must be 12 bytes, got ${iv.byteLength}`);
  }

  const kem = await hybridKemDecapsulate({
    x25519EphemeralPublicKey: params.part2.x25519EphemeralPublicKey,
    mlKem768Ciphertext: params.part2.mlKem768Ciphertext,
    recipientIdentity: params.recipientIdentity,
  });

  const aesKey = await deriveHybridAesKey({
    ssX25519: kem.ssX25519,
    ssMlKem768: kem.ssMlKem768,
    extraIkm: keyCopy,
    salt: params.messageId,
    info: "postmodern-v0.1-part2",
  });

  const ciphertext = base64UrlToBytes(params.part2.ciphertext);
  const aad = buildPart2Aad({
    messageId: params.messageId,
    from: params.from,
    to: params.to,
    secretHash: params.part2.secretHash.toLowerCase(),
  });

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    aesKey,
    ciphertext,
  );

  return textDecoder.decode(decrypted);
}

export function isEncryptedPart1(part1: Part1Payload): part1 is EncryptedPart1 {
  return Boolean((part1 as EncryptedPart1).encrypted === true);
}

export function canonicalPart1Json(part1: Part1Preview): string {
  return JSON.stringify({
    subject: part1.subject,
    summary: part1.summary,
    senderName: part1.senderName ?? "",
  });
}

export async function canonicalEnvelopeSigningInput(
  envelope: UnsignedEnvelope | Envelope,
): Promise<Uint8Array<ArrayBuffer>> {
  let part1Digest: string;
  if (isEncryptedPart1(envelope.part1)) {
    const canonicalEncPart1 = JSON.stringify({
      encrypted: true,
      suite: envelope.part1.suite,
      algorithm: envelope.part1.algorithm,
      x25519EphemeralPublicKey: envelope.part1.x25519EphemeralPublicKey,
      mlKem768Ciphertext: envelope.part1.mlKem768Ciphertext,
      iv: envelope.part1.iv,
      ciphertext: envelope.part1.ciphertext,
    });
    part1Digest = await sha256Hex(canonicalEncPart1);
  } else {
    part1Digest = await sha256Hex(canonicalPart1Json(envelope.part1));
  }

  let bodyLine = "body:";
  let part2Line = "part2:";
  let paymentLine = "payment:";

  if (envelope.mode === "direct") {
    const bodyHash = await sha256Hex(envelope.body);
    bodyLine = `body:${bodyHash}`;
  } else {
    const ctHash = await sha256Hex(envelope.part2.ciphertext);
    const mlKemCtHash = await sha256Hex(envelope.part2.mlKem768Ciphertext);
    part2Line =
      `part2:${envelope.part2.suite}:${envelope.part2.algorithm}:${envelope.part2.x25519EphemeralPublicKey}:${mlKemCtHash}:${envelope.part2.iv}:${envelope.part2.secretHash}:${ctHash}`;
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
    `part1:${part1Digest}`,
    bodyLine,
    part2Line,
    paymentLine,
  ].join("\n");

  return encodeUtf8(canonical);
}

export async function signEnvelope(
  envelope: UnsignedEnvelope,
  identity: PostmodernIdentity,
  options?: { deterministicMlDsa?: boolean },
): Promise<Envelope> {
  const signingInput = await canonicalEnvelopeSigningInput(envelope);

  const edSig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", identity.signing.ed25519.privateKey, signingInput),
  );
  const mlDsaSig = ml_dsa65.sign(
    signingInput,
    identity.signing.mlDsa65.secretKey,
    options?.deterministicMlDsa ? { extraEntropy: false } : undefined,
  );

  const signature: HybridSignature = {
    suite: SIGNING_SUITE,
    ed25519: `ed25519:${bytesToBase64Url(edSig)}`,
    mlDsa65: `ml-dsa-65:${bytesToBase64Url(mlDsaSig)}`,
  };

  return {
    ...envelope,
    signature,
  } as Envelope;
}

export async function verifyEnvelopeSignature(
  envelope: Envelope,
  signingKeys: WellKnownPublicKeys["signing"],
): Promise<boolean> {
  if (!envelope.signature || envelope.signature.suite !== SIGNING_SUITE) {
    return false;
  }
  if (!signingKeys || signingKeys.suite !== SIGNING_SUITE) {
    return false;
  }

  try {
    const signingInput = await canonicalEnvelopeSigningInput(envelope);

    // 1. Verify Ed25519 signature.
    const edPub = await importEd25519PublicKey(signingKeys.ed25519);
    const edSigBytes = stripPrefix(envelope.signature.ed25519, "ed25519:", "Ed25519 signature");
    if (edSigBytes.byteLength !== 64) {
      return false;
    }
    const edValid = await crypto.subtle.verify("Ed25519", edPub, edSigBytes, signingInput);
    if (!edValid) {
      return false;
    }

    // 2. Verify ML-DSA-65 signature (BOTH signatures must verify).
    const mlDsaPub = importMlDsa65PublicKey(signingKeys.mlDsa65);
    const mlDsaSigBytes = stripPrefix(envelope.signature.mlDsa65, "ml-dsa-65:", "ML-DSA-65 signature");
    if (mlDsaSigBytes.byteLength !== ml_dsa65.lengths.signature) {
      return false;
    }
    return ml_dsa65.verify(mlDsaSigBytes, signingInput, mlDsaPub);
  } catch {
    return false;
  }
}
