import { createHash, generateKeyPairSync, verify } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { compressedPublicKey, isLowS, toLowS, verifyDigest } from "../src/signature.ts";
import { localSigner } from "./fakes.ts";

const message = Buffer.from("a message to sign");
const digest = createHash("sha256").update(message).digest();

/** An independent verifier: OpenSSL through Node, which accepts either half of `s`. */
function opensslVerifies(der: Uint8Array, compressed: Uint8Array): boolean {
  const point = secp256k1.Point.fromBytes(compressed).toBytes(false);
  const key = { kty: "EC", crv: "secp256k1", x: Buffer.from(point.subarray(1, 33)).toString("base64url"), y: Buffer.from(point.subarray(33)).toString("base64url") };
  return verify("sha256", message, { key, format: "jwk", dsaEncoding: "der" }, der);
}

test("a high-s signature is rewritten to low-s and still verifies, also with OpenSSL", async () => {
  const { signer, publicKey } = localSigner({ highS: true });
  const high = await signer.sign(digest);
  assert.equal(isLowS(high), false);
  assert.equal(opensslVerifies(high, publicKey), true, "the high form is mathematically valid");
  assert.equal(verifyDigest(digest, high, publicKey), false, "but this service refuses it");

  const low = toLowS(high);
  assert.equal(isLowS(low), true);
  assert.equal(verifyDigest(digest, low, publicKey), true);
  assert.equal(opensslVerifies(low, publicKey), true);
});

test("a low-s signature is left exactly as it was", async () => {
  const { signer } = localSigner();
  const low = await signer.sign(digest);
  assert.deepEqual(toLowS(low), low);
});

test("verification refuses another digest, another key, damaged bytes and a short digest", async () => {
  const a = localSigner();
  const b = localSigner();
  const sig = await a.signer.sign(digest);
  const other = createHash("sha256").update("another message").digest();
  assert.equal(verifyDigest(digest, sig, a.publicKey), true);
  assert.equal(verifyDigest(other, sig, a.publicKey), false);
  assert.equal(verifyDigest(digest, sig, b.publicKey), false);
  const damaged = Uint8Array.from(sig);
  damaged[damaged.length - 1] = (damaged.at(-1) ?? 0) ^ 1;
  assert.equal(verifyDigest(digest, damaged, a.publicKey), false);
  assert.equal(verifyDigest(digest, new Uint8Array(70), a.publicKey), false);
  assert.equal(verifyDigest(digest.subarray(0, 31), sig, a.publicKey), false);
});

test("a KMS-style public key is reduced to the compressed point", () => {
  for (let i = 0; i < 8; i++) {
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "secp256k1" });
    const point = compressedPublicKey(publicKey.export({ format: "der", type: "spki" }));
    assert.equal(point.length, 33);
    const back = secp256k1.Point.fromBytes(point).toBytes(false);
    const jwk = publicKey.export({ format: "jwk" });
    assert.equal(Buffer.from(back.subarray(1, 33)).toString("base64url"), jwk.x);
    assert.equal(Buffer.from(back.subarray(33)).toString("base64url"), jwk.y);
  }
});

test("a key on another curve is refused", () => {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  assert.throws(() => compressedPublicKey(publicKey.export({ format: "der", type: "spki" })), /expected a secp256k1 public key/);
});
