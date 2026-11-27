/**
 * secp256k1 signature handling.
 *
 * AWS KMS returns a DER signature whose `s` may be in either half of the group order. Both halves verify
 * mathematically, so anyone can turn one valid signature into a second one, and Bitcoin-family networks reject the
 * high half. Every signature that leaves this service is converted to the low half and then verified.
 */
import { createPublicKey } from "node:crypto";
import { secp256k1 } from "@noble/curves/secp256k1.js";

export const ORDER: bigint = secp256k1.Point.Fn.ORDER;
const HALF_ORDER = ORDER >> 1n;

export function isLowS(der: Uint8Array): boolean {
  return secp256k1.Signature.fromBytes(der, "der").s <= HALF_ORDER;
}

/** The same signature with `s` in the low half, in DER. Throws if the bytes are not a DER signature. */
export function toLowS(der: Uint8Array): Uint8Array {
  const { r, s } = secp256k1.Signature.fromBytes(der, "der");
  return new secp256k1.Signature(r, s > HALF_ORDER ? ORDER - s : s).toBytes("der");
}

/** True only for a low-`s` DER signature of this 32-byte digest by this public key. Never throws on bad input. */
export function verifyDigest(digest: Uint8Array, der: Uint8Array, publicKey: Uint8Array): boolean {
  if (digest.length !== 32) return false;
  try {
    return secp256k1.verify(der, digest, publicKey, { prehash: false, format: "der", lowS: true });
  } catch {
    return false;
  }
}

/** The 33-byte compressed point from the DER SubjectPublicKeyInfo that KMS returns. Rejects any other curve. */
export function compressedPublicKey(spki: Uint8Array): Uint8Array {
  const jwk = createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" }).export({ format: "jwk" });
  if (jwk.crv !== "secp256k1" || !jwk.x || !jwk.y) throw new Error(`expected a secp256k1 public key, got ${jwk.crv ?? jwk.kty ?? "unknown"}`);
  const y = Buffer.from(jwk.y, "base64url");
  return Uint8Array.from([(y.at(-1) ?? 0) & 1 ? 3 : 2, ...Buffer.from(jwk.x, "base64url")]);
}
