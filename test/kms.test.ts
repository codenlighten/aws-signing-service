import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { GetPublicKeyCommand, KMSClient, SignCommand } from "@aws-sdk/client-kms";
import { mockClient } from "aws-sdk-client-mock";
import { kmsSigner } from "../src/kms.ts";

const spki = generateKeyPairSync("ec", { namedCurve: "secp256k1" }).publicKey.export({ format: "der", type: "spki" });

test("KMS is asked to sign the digest itself, with ECDSA_SHA_256", async () => {
  const kms = mockClient(KMSClient);
  kms.on(SignCommand).resolves({ Signature: new Uint8Array([1, 2, 3]) });
  const digest = new Uint8Array(32).fill(7);
  await kmsSigner(new KMSClient({ region: "us-east-1" }), "alias/signing").sign(digest);
  assert.deepEqual(kms.commandCalls(SignCommand)[0]?.args[0].input, {
    KeyId: "alias/signing", Message: digest, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256",
  });
});

test("the public key is fetched once, and a failed fetch is tried again", async () => {
  const kms = mockClient(KMSClient);
  kms.on(GetPublicKeyCommand).rejectsOnce(new Error("throttled")).resolves({ PublicKey: spki });
  const signer = kmsSigner(new KMSClient({ region: "us-east-1" }), "alias/signing");
  await assert.rejects(signer.publicKey(), /throttled/);
  assert.equal((await signer.publicKey()).length, 33);
  await signer.publicKey();
  assert.equal(kms.commandCalls(GetPublicKeyCommand).length, 2);
});

test("an empty answer from KMS is an error", async () => {
  const kms = mockClient(KMSClient);
  kms.on(SignCommand).resolves({});
  kms.on(GetPublicKeyCommand).resolves({});
  const signer = kmsSigner(new KMSClient({ region: "us-east-1" }), "alias/signing");
  await assert.rejects(signer.sign(new Uint8Array(32)), /no signature/);
  await assert.rejects(signer.publicKey(), /no public key/);
});
