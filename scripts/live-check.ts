/**
 * Acceptance checks against a deployed copy, signed with your own AWS credentials.
 *
 *   API_URL=https://... AWS_REGION=us-east-1 npm run live-check
 *
 * It creates a few receipts (a few KMS signatures) and prints one line per check. It prints no account data.
 */
import { createHash, randomUUID } from "node:crypto";
import { Sha256 } from "@aws-crypto/sha256-js";
import { fromNodeProviderChain } from "@aws-sdk/credential-providers";
import { HttpRequest } from "@smithy/protocol-http";
import { SignatureV4 } from "@smithy/signature-v4";
import { isLowS, verifyDigest } from "../src/signature.ts";

const base = process.env["API_URL"];
const region = process.env["AWS_REGION"];
if (!base || !region) {
  console.error("set API_URL (terraform output -raw api_url) and AWS_REGION");
  process.exit(2);
}
const signer = new SignatureV4({ service: "execute-api", region, credentials: fromNodeProviderChain(), sha256: Sha256 });

async function call(method: "GET" | "POST", path: string, options: { body?: string; key?: string; unsigned?: boolean } = {}) {
  const url = new URL(path, base);
  let headers: Record<string, string> = { host: url.host };
  if (options.body !== undefined) headers["content-type"] = "application/json";
  if (options.key) headers["idempotency-key"] = options.key;
  if (!options.unsigned) {
    const request = new HttpRequest({ method, protocol: url.protocol, hostname: url.hostname, path: url.pathname, headers, body: options.body });
    headers = (await signer.sign(request)).headers;
  }
  const response = await fetch(url, { method, headers, ...(options.body === undefined ? {} : { body: options.body }) });
  const text = await response.text();
  let body: Record<string, string> = {};
  try {
    body = JSON.parse(text) as Record<string, string>;
  } catch {
    // some gateway errors are not JSON
  }
  return { status: response.status, body };
}

let failed = 0;
function check(name: string, ok: boolean, detail = "") {
  if (!ok) failed++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
}

const digest = createHash("sha256").update(`live check ${randomUUID()}`).digest("hex");
const other = createHash("sha256").update("something else").digest("hex");
const key = `live-${randomUUID()}`;
const body = JSON.stringify({ digest });

for (const [method, path] of [["POST", "/signatures"], ["GET", "/public-key"], ["GET", `/signatures/${key}`]] as const) {
  const r = await call(method, path, { unsigned: true, ...(method === "POST" ? { body, key } : {}) });
  check(`unsigned ${method} ${path.split("/")[1] ?? ""} is refused`, r.status === 403, `status ${r.status}`);
}
const pk = await call("GET", "/public-key");
check("public key is served to a signed request", pk.status === 200 && /^0[23][0-9a-f]{64}$/.test(pk.body["publicKey"] ?? ""), `status ${pk.status}`);
check("the refused unsigned request left no receipt", (await call("GET", `/signatures/${key}`)).status === 404);

const first = await call("POST", "/signatures", { body, key });
check("sign returns 201", first.status === 201, `status ${first.status}`);
const signature = Buffer.from(first.body["signature"] ?? "", "hex");
const publicKey = Buffer.from(pk.body["publicKey"] ?? "", "hex");
check("the signature verifies offline against the served public key", verifyDigest(Buffer.from(digest, "hex"), signature, publicKey));
check("the signature is low-s", signature.length > 0 && isLowS(signature));
check("a changed digest does not verify", !verifyDigest(Buffer.from(other, "hex"), signature, publicKey));

const again = await call("POST", "/signatures", { body, key });
check("a repeat returns 200 with the same signature", again.status === 200 && again.body["signature"] === first.body["signature"], `status ${again.status}`);
const conflict = await call("POST", "/signatures", { body: JSON.stringify({ digest: other }), key });
check("the same key with another digest is 409", conflict.status === 409, `status ${conflict.status}`);
const fetched = await call("GET", `/signatures/${key}`);
check("the receipt can be read back", fetched.status === 200 && fetched.body["signature"] === first.body["signature"], `status ${fetched.status}`);
const bad = await call("POST", "/signatures", { body: JSON.stringify({ digest: "xyz" }), key: `live-${randomUUID()}` });
check("a malformed digest is 400", bad.status === 400, `status ${bad.status}`);

const raced = `live-${randomUUID()}`;
const results = await Promise.all(Array.from({ length: 4 }, () => call("POST", "/signatures", { body, key: raced })));
const ok = results.filter((r) => r.status === 200 || r.status === 201);
check("simultaneous repeats hand out one signature", ok.length > 0 && new Set(ok.map((r) => r.body["signature"])).size === 1, results.map((r) => r.status).join(","));

console.log(failed ? `\n${failed} check(s) failed` : "\nall checks passed");
process.exit(failed ? 1 : 0);
