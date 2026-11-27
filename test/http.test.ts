import { test } from "node:test";
import assert from "node:assert/strict";
import { router } from "../src/http.ts";
import type { Signer } from "../src/kms.ts";
import { signingService } from "../src/service.ts";
import { isLowS, verifyDigest } from "../src/signature.ts";
import { event, localSigner, memoryStore } from "./fakes.ts";

const DIGEST = "ab".repeat(32);
const KEY = "request-0001";

function setup(signerOverride?: Signer) {
  const local = localSigner({ highS: true });
  const store = memoryStore();
  const logs: Record<string, unknown>[] = [];
  const handle = router(signingService(signerOverride ?? local.signer, store), (line) => logs.push(line));
  const call = async (...args: Parameters<typeof event>) => {
    const response = await handle(event(...args));
    return { status: response.statusCode, body: JSON.parse(response.body) as Record<string, string> };
  };
  return { ...local, store, logs, call };
}

const sign = (digest = DIGEST, key = KEY, userId?: string) => ["POST /signatures", { body: { digest }, key, ...(userId ? { userId } : {}) }] as const;

test("signing returns a low-s signature that verifies, and 201", async () => {
  const { call, publicKey } = setup();
  const { status, body } = await call(...sign());
  assert.equal(status, 201);
  const signature = Buffer.from(body["signature"] ?? "", "hex");
  assert.equal(isLowS(signature), true);
  assert.equal(verifyDigest(Buffer.from(DIGEST, "hex"), signature, publicKey), true);
  assert.equal(body["publicKey"], Buffer.from(publicKey).toString("hex"));
  assert.equal(body["digest"], DIGEST);
});

test("repeating a request returns the first receipt without using the key again", async () => {
  const { call, signed } = setup();
  const first = await call(...sign());
  const again = await call(...sign());
  assert.equal(again.status, 200);
  assert.deepEqual(again.body, first.body);
  assert.equal(signed.length, 1);
});

test("reusing a key for another digest is refused and the key is not used", async () => {
  const { call, signed } = setup();
  await call(...sign());
  const { status, body } = await call(...sign("cd".repeat(32)));
  assert.equal(status, 409);
  assert.match(body["error"] ?? "", /different digest/);
  assert.equal(signed.length, 1);
});

test("the intent is recorded before the key is used, and a retry finishes the job", async () => {
  const local = localSigner();
  let fail = true;
  const { call, store } = setup({
    publicKey: () => local.signer.publicKey(),
    sign: async (d) => {
      if (fail) {
        fail = false;
        throw new Error("KMS unavailable");
      }
      return local.signer.sign(d);
    },
  });
  assert.equal((await call(...sign())).status, 500);
  assert.equal(store.items.size, 1, "the intent survives the failure");
  const pending = await call("GET /signatures/{key}", { path: KEY });
  assert.equal(pending.status, 202);
  assert.equal((await call(...sign())).status, 201);
  assert.equal((await call("GET /signatures/{key}", { path: KEY })).status, 200);
});

test("if the intent cannot be recorded, the key is not used", async () => {
  const local = localSigner();
  const store = memoryStore();
  store.createIntent = async () => {
    throw new Error("database unavailable");
  };
  const handle = router(signingService(local.signer, store), () => undefined);
  assert.equal((await handle(event(...sign()))).statusCode, 500);
  assert.equal(local.signed.length, 0);
});

test("a signature that does not match the public key is never returned", async () => {
  const a = localSigner();
  const b = localSigner();
  const { call, store, logs } = setup({ publicKey: () => b.signer.publicKey(), sign: (d) => a.signer.sign(d) });
  const { status, body } = await call(...sign());
  assert.equal(status, 500);
  assert.deepEqual(body, { error: "the request could not be completed", requestId: "req-1" });
  assert.equal(store.items.size, 1, "no signature item");
  assert.match(String(logs[0]?.["error"]), /does not verify/);
});

test("receipts are private to the IAM principal, and shared by its sessions", async () => {
  const { call } = setup();
  await call(...sign(DIGEST, KEY, "AROAEXAMPLEROLE:session-1"));
  const get = (userId: string) => call("GET /signatures/{key}", { path: KEY, userId });
  assert.equal((await get("AROAEXAMPLEROLE:session-2")).status, 200);
  assert.equal((await get("AIDASOMEONEELSE")).status, 404);
  // another principal may use the same key for its own request
  assert.equal((await call(...sign("cd".repeat(32), KEY, "AIDASOMEONEELSE"))).status, 201);
});

test("federated users with the same account prefix do not share receipts", async () => {
  const { call } = setup();
  assert.equal((await call(...sign(DIGEST, KEY, "111122223333:alice"))).status, 201);
  assert.equal((await call("GET /signatures/{key}", { path: KEY, userId: "111122223333:bob" })).status, 404);
  assert.equal((await call("GET /signatures/{key}", { path: KEY, userId: "111122223333:alice" })).status, 200);
  assert.equal((await call("GET /signatures/{key}", { path: KEY, userId: "111122223333" })).status, 404);
});

test("a request with no verified IAM identity is refused before anything happens", async () => {
  const { call, store, signed } = setup();
  for (const userId of [null, "", "bad#owner:x", "has space"]) {
    const { status } = await call("POST /signatures", { body: { digest: DIGEST }, key: KEY, userId });
    assert.equal(status, 401, String(userId));
  }
  assert.equal(store.items.size + signed.length, 0);
});

test("malformed requests are refused with a reason, and nothing is signed", async () => {
  const { call, store, signed } = setup();
  const cases: [string, Parameters<typeof event>[1]][] = [
    ["no key", { body: { digest: DIGEST } }],
    ["short key", { body: { digest: DIGEST }, key: "short" }],
    ["key with a separator", { body: { digest: DIGEST }, key: "abc#12345678" }],
    ["no body", { key: KEY }],
    ["not JSON", { body: "{", key: KEY }],
    ["array", { body: [DIGEST], key: KEY }],
    ["null", { body: "null", key: KEY }],
    ["upper case", { body: { digest: DIGEST.toUpperCase() }, key: KEY }],
    ["short digest", { body: { digest: "ab".repeat(31) }, key: KEY }],
    ["number", { body: { digest: 5 }, key: KEY }],
    ["extra field", { body: { digest: DIGEST, keyId: "alias/other" }, key: KEY }],
    ["too large", { body: { digest: DIGEST, pad: "x".repeat(2000) }, key: KEY }],
  ];
  for (const [name, options] of cases) {
    const { status, body } = await call("POST /signatures", options);
    assert.equal(status, 400, name);
    assert.ok(body["error"], name);
  }
  assert.equal(store.items.size + signed.length, 0);
});

test("a base64 body is decoded, the public key is served, unknown things are 404", async () => {
  const { call, publicKey } = setup();
  assert.equal((await call("POST /signatures", { body: { digest: DIGEST }, key: KEY, base64: true })).status, 201);
  assert.deepEqual((await call("GET /public-key")).body, { publicKey: Buffer.from(publicKey).toString("hex"), curve: "secp256k1" });
  assert.equal((await call("GET /signatures/{key}", { path: "never-used-1" })).status, 404);
  assert.equal((await call("DELETE /signatures/{key}", { path: KEY })).status, 404);
});

test("responses never carry the caller's ARN or the account number", async () => {
  const { call } = setup();
  const answers = [await call(...sign()), await call("GET /signatures/{key}", { path: KEY })];
  for (const a of answers) assert.doesNotMatch(JSON.stringify(a.body), /arn:|111122223333/);
});
