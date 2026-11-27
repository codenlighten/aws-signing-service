/** Stand-ins used by the tests. The signer does real secp256k1 signing with a throwaway key. */
import { secp256k1 } from "@noble/curves/secp256k1.js";
import type { ApiEvent } from "../src/http.ts";
import type { Signer } from "../src/kms.ts";
import { ORDER } from "../src/signature.ts";
import type { Intent, ReceiptStore, Signed } from "../src/store.ts";

/** Behaves like KMS in the way that matters here: DER output, with `s` in the high half when `highS` is set. */
export function localSigner(options: { highS?: boolean } = {}) {
  const secret = secp256k1.utils.randomSecretKey();
  const publicKey = secp256k1.getPublicKey(secret, true);
  const signed: Uint8Array[] = [];
  const signer: Signer = {
    publicKey: async () => publicKey,
    sign: async (digest) => {
      signed.push(digest);
      const compact = secp256k1.sign(digest, secret, { prehash: false, lowS: true });
      const { r, s } = secp256k1.Signature.fromBytes(compact, "compact");
      return new secp256k1.Signature(r, options.highS ? ORDER - s : s).toBytes("der");
    },
  };
  return { signer, publicKey, signed };
}

export function memoryStore(): ReceiptStore & { items: Map<string, object> } {
  const items = new Map<string, object>();
  const create = async (id: string, value: object) => (items.has(id) ? false : (items.set(id, value), true));
  return {
    items,
    createIntent: (o, k, intent) => create(`${o}#${k}#intent`, intent),
    getIntent: async (o, k) => items.get(`${o}#${k}#intent`) as Intent | undefined,
    createSignature: (o, k, signed) => create(`${o}#${k}#signature`, signed),
    getSignature: async (o, k) => items.get(`${o}#${k}#signature`) as Signed | undefined,
  };
}

export function event(routeKey: string, options: { body?: unknown; key?: string; userId?: string | null; path?: string; base64?: boolean } = {}): ApiEvent {
  const userId = options.userId === undefined ? "AROAEXAMPLEROLE:session-1" : options.userId;
  const text = typeof options.body === "string" ? options.body : options.body === undefined ? undefined : JSON.stringify(options.body);
  return {
    routeKey,
    headers: options.key === undefined ? {} : { "idempotency-key": options.key },
    pathParameters: options.path === undefined ? undefined : { key: options.path },
    body: options.base64 && text !== undefined ? Buffer.from(text).toString("base64") : text,
    isBase64Encoded: options.base64 ?? false,
    requestContext: {
      requestId: "req-1",
      authorizer: userId === null ? undefined : { iam: { userId, userArn: "arn:aws:sts::111122223333:assumed-role/caller/session-1" } },
    },
  };
}
