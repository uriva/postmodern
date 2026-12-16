import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  exportPrivateKeyFile,
  exportPublicKeys,
  generateIdentity,
} from "./crypto.ts";
import { PROTOCOL_VERSION } from "./types.ts";

interface KeygenArgs {
  domain: string;
  outFile?: string;
  amount: string;
  currency: string;
  expirySeconds: number;
}

function parseArgs(argv: string[]): KeygenArgs {
  let domain = "alice.example";
  let outFile: string | undefined;
  let amount = "0.10";
  let currency = "USD";
  let expirySeconds = 600;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--domain" && argv[i + 1]) {
      domain = argv[++i].replace(/^https?:\/\//, "").replace(/\/+$/, "");
    } else if (arg === "--out" && argv[i + 1]) {
      outFile = argv[++i];
    } else if (arg === "--amount" && argv[i + 1]) {
      amount = argv[++i];
    } else if (arg === "--currency" && argv[i + 1]) {
      currency = argv[++i];
    } else if (arg === "--expiry" && argv[i + 1]) {
      const parsed = Number.parseInt(argv[++i], 10);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        throw new Error("--expiry must be a positive integer");
      }
      expirySeconds = parsed;
    } else if (arg === "--help" || arg === "-h") {
      console.log(`Usage: npm run keygen -- [--domain <host>] [--out <keyfile.json>] [--amount 0.10] [--currency USD] [--expiry 600]

Generates a hybrid post-quantum Postmodern identity:
  - Signing:    Ed25519 + ML-DSA-65 (FIPS 204)
  - Encryption: X25519  + ML-KEM-768 (FIPS 203)
`);
      process.exit(0);
    }
  }

  return { domain, outFile, amount, currency, expirySeconds };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const identity = await generateIdentity();
  const publicKeys = exportPublicKeys(identity);
  const privateKeyFile = await exportPrivateKeyFile(identity);

  const wellKnown = {
    version: PROTOCOL_VERSION,
    id: `https://${args.domain}/.well-known/postmodern.json`,
    inbox: `https://${args.domain}/inbox`,
    publicKeys,
    deposit: {
      amount: args.amount,
      currency: args.currency,
      expirySeconds: args.expirySeconds,
      paymentMethods: [
        { id: "lightning-htlc" },
        { id: "x402-hashlock" },
      ],
    },
  };

  console.log("Generated hybrid post-quantum Postmodern identity:");
  console.log(`  signing    : ${publicKeys.signing.suite}`);
  console.log(`  encryption : ${publicKeys.encryption.suite}\n`);

  console.log("1) Ready-to-host /.well-known/postmodern.json:\n");
  console.log(JSON.stringify(wellKnown, null, 2));
  console.log("");

  if (args.outFile) {
    const abs = resolve(args.outFile);
    await writeFile(abs, JSON.stringify(privateKeyFile, null, 2) + "\n", {
      encoding: "utf8",
      mode: 0o600,
    });
    console.log(`2) Private key file written to ${abs} (keep secret, mode 0600).`);
  } else {
    console.log("2) Private key JSON (store securely, do not publish):\n");
    console.log(JSON.stringify(privateKeyFile, null, 2));
  }
}

void main().catch((err) => {
  console.error(`keygen failed: ${(err as Error).message}`);
  process.exit(1);
});
