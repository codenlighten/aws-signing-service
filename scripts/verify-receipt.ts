/**
 * Check a receipt without calling AWS.
 *
 *   node scripts/verify-receipt.ts receipt.json <expected public key, hex>
 *
 * Give the public key you obtained earlier by a route you trust. A receipt checked only against the key it carries
 * shows nothing: anyone can make a matching pair.
 */
import { readFileSync } from "node:fs";
import { verifyDigest } from "../src/signature.ts";

const [file, expected] = process.argv.slice(2);
if (!file || !expected) {
  console.error("usage: node scripts/verify-receipt.ts receipt.json <expected public key, hex>");
  process.exit(2);
}
const receipt = JSON.parse(readFileSync(file, "utf8")) as Partial<Record<"digest" | "signature" | "publicKey", string>>;
const hex = (value: string | undefined) => Buffer.from(value ?? "", "hex");
if (receipt.publicKey !== expected.toLowerCase()) {
  console.log("REFUSED: the receipt names a different public key");
  process.exit(1);
}
const ok = verifyDigest(hex(receipt.digest), hex(receipt.signature), hex(expected));
console.log(ok ? "VALID: this key signed this digest" : "REFUSED: the signature does not verify");
process.exit(ok ? 0 : 1);
