import type { Signer } from "./kms.ts";
import { toLowS, verifyDigest } from "./signature.ts";
import type { ReceiptStore, Signed } from "./store.ts";

export interface Caller {
  /** Stable identity of the IAM principal; receipts are private to it. */
  owner: string;
  /** Full ARN, kept in the receipt for the audit trail and never returned. */
  arn: string;
}

export interface Receipt extends Signed {
  idempotencyKey: string;
  digest: string;
}

/** The same idempotency key was already used for a different digest. */
export class ConflictError extends Error {}

export function signingService(signer: Signer, store: ReceiptStore, now: () => Date = () => new Date()) {
  return {
    publicKey: () => signer.publicKey(),

    async sign(caller: Caller, idempotencyKey: string, digest: string): Promise<{ receipt: Receipt; replayed: boolean }> {
      const done = (signed: Signed, replayed: boolean) => ({ receipt: { idempotencyKey, digest, ...signed }, replayed });

      // 1. Record the request before touching the key: no signature is asked for unless a request is on record.
      //    This is not a log of every use: retries and simultaneous repeats can sign more than once for one request.
      const first = await store.createIntent(caller.owner, idempotencyKey, { digest, requestedAt: now().toISOString(), requestedBy: caller.arn });
      if (!first) {
        const intent = await store.getIntent(caller.owner, idempotencyKey);
        if (!intent) throw new Error("an intent exists but cannot be read");
        if (intent.digest !== digest) throw new ConflictError("this Idempotency-Key was already used for a different digest");
        const earlier = await store.getSignature(caller.owner, idempotencyKey);
        if (earlier) return done(earlier, true);
        // an earlier attempt stopped between the two writes: sign again, the first recorded signature wins
      }

      // 2. Sign, normalise, and check the result against the public key before trusting it.
      const bytes = Buffer.from(digest, "hex");
      const signature = toLowS(await signer.sign(bytes));
      const publicKey = await signer.publicKey();
      if (!verifyDigest(bytes, signature, publicKey)) throw new Error("the signature from the key service does not verify");

      // 3. Record what is handed out.
      const signed: Signed = { signature: Buffer.from(signature).toString("hex"), publicKey: Buffer.from(publicKey).toString("hex"), signedAt: now().toISOString() };
      if (await store.createSignature(caller.owner, idempotencyKey, signed)) return done(signed, false);
      const winner = await store.getSignature(caller.owner, idempotencyKey);
      if (!winner) throw new Error("a signature exists but cannot be read");
      return done(winner, true);
    },

    async receipt(caller: Caller, idempotencyKey: string): Promise<Receipt | "pending" | undefined> {
      const intent = await store.getIntent(caller.owner, idempotencyKey);
      if (!intent) return undefined;
      const signed = await store.getSignature(caller.owner, idempotencyKey);
      return signed ? { idempotencyKey, digest: intent.digest, ...signed } : "pending";
    },
  };
}

export type SigningService = ReturnType<typeof signingService>;
