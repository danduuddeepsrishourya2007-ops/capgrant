import {
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  createHash,
} from "node:crypto";
import type { Identity } from "./types.js";

/**
 * Creates a new Ed25519 keypair for an agent. Every agent that will ever
 * mint or attenuate a token needs one of these. Uses Node's built-in
 * crypto module -- no external dependency, no network call, no key server.
 */
export function createIdentity(): Identity {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString(),
  };
}

/** Stable short id derived from a public key, for readable logs/subjects. */
export function fingerprint(publicKeyPem: string): string {
  return createHash("sha256")
    .update(publicKeyPem)
    .digest("base64url")
    .slice(0, 12);
}

export function signBytes(data: Buffer, privateKeyPem: string): string {
  // Ed25519 is a one-shot signature scheme: algorithm must be null.
  const sig = cryptoSign(null, data, privateKeyPem);
  return sig.toString("base64");
}

export function verifyBytes(
  data: Buffer,
  signature: string,
  publicKeyPem: string
): boolean {
  try {
    return cryptoVerify(
      null,
      data,
      publicKeyPem,
      Buffer.from(signature, "base64")
    );
  } catch {
    return false;
  }
}

/** Deterministic byte representation of an object, for signing/verifying. */
export function canonicalize(obj: unknown): Buffer {
  return Buffer.from(canonicalJson(obj), "utf8");
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v) ?? "null").join(",")}]`;
  }
  // JSON.stringify silently drops keys whose value is `undefined` -- since
  // tokens get round-tripped through JSON.stringify for storage/transport,
  // the canonical form used for signing must drop them too, or a token
  // signed in-memory (before ever touching disk) won't verify after being
  // read back from a file.
  const keys = Object.keys(value as Record<string, unknown>)
    .filter((k) => (value as Record<string, unknown>)[k] !== undefined)
    .sort();
  const body = keys
    .map(
      (k) => `${JSON.stringify(k)}:${canonicalJson((value as Record<string, unknown>)[k])}`
    )
    .join(",");
  return `{${body}}`;
}
