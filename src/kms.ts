import { GetPublicKeyCommand, KMSClient, SignCommand } from "@aws-sdk/client-kms";
import { compressedPublicKey } from "./signature.ts";

export interface Signer {
  /** 33-byte compressed secp256k1 point. */
  publicKey(): Promise<Uint8Array>;
  /** DER signature of a 32-byte digest, exactly as the key service returned it. */
  sign(digest: Uint8Array): Promise<Uint8Array>;
}

/** Signs with an AWS KMS key. The private key never leaves KMS. */
export function kmsSigner(client: KMSClient, keyId: string): Signer {
  let cached: Promise<Uint8Array> | undefined;

  async function fetchPublicKey(): Promise<Uint8Array> {
    const out = await client.send(new GetPublicKeyCommand({ KeyId: keyId }));
    if (!out.PublicKey) throw new Error("KMS returned no public key");
    return compressedPublicKey(out.PublicKey);
  }

  return {
    publicKey() {
      // cached per process; a failed fetch is not remembered
      cached ??= fetchPublicKey().catch((error: unknown) => {
        cached = undefined;
        throw error;
      });
      return cached;
    },
    async sign(digest) {
      // DIGEST: KMS signs these 32 bytes as they are. With RAW it would hash them again.
      const out = await client.send(new SignCommand({ KeyId: keyId, Message: digest, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" }));
      if (!out.Signature) throw new Error("KMS returned no signature");
      return out.Signature;
    },
  };
}
