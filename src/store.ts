/**
 * Receipts. Each request leaves two items, which this code writes once and never changes:
 *   intent     written before the key is used: who asked, for which digest, when
 *   signature  written after signing: the signature that was handed out
 * Both writes are conditional, so the first writer wins. That is a rule of this code, not of the table: a function
 * changed to write unconditionally could replace an item, so these are records, not tamper-proof evidence.
 */
import { ConditionalCheckFailedException, DynamoDBClient, GetItemCommand, PutItemCommand, type AttributeValue } from "@aws-sdk/client-dynamodb";

export interface Intent {
  digest: string;
  requestedAt: string;
  requestedBy: string;
}

export interface Signed {
  signature: string;
  publicKey: string;
  signedAt: string;
}

export interface ReceiptStore {
  /** False if an intent already exists for this owner and key. */
  createIntent(owner: string, key: string, intent: Intent): Promise<boolean>;
  getIntent(owner: string, key: string): Promise<Intent | undefined>;
  /** False if a signature is already recorded for this owner and key. */
  createSignature(owner: string, key: string, signed: Signed): Promise<boolean>;
  getSignature(owner: string, key: string): Promise<Signed | undefined>;
}

type Item = Record<string, AttributeValue>;

export function dynamoStore(client: DynamoDBClient, table: string): ReceiptStore {
  // "#" cannot occur in a caller's key (see request.ts), so one owner can never address another's items.
  const id = (owner: string, key: string, kind: string): Item => ({ pk: { S: `${owner}#${key}` }, sk: { S: kind } });

  async function create(owner: string, key: string, kind: string, fields: object): Promise<boolean> {
    const item: Item = id(owner, key, kind);
    for (const [name, value] of Object.entries(fields)) item[name] = { S: String(value) };
    try {
      await client.send(new PutItemCommand({ TableName: table, Item: item, ConditionExpression: "attribute_not_exists(pk)" }));
      return true;
    } catch (error) {
      if (error instanceof ConditionalCheckFailedException) return false;
      throw error;
    }
  }

  async function read<T>(owner: string, key: string, kind: string, names: readonly (keyof T & string)[]): Promise<T | undefined> {
    // consistent read: it must see an item that has just made a conditional write fail
    const out = await client.send(new GetItemCommand({ TableName: table, Key: id(owner, key, kind), ConsistentRead: true }));
    const item = out.Item;
    if (!item) return undefined;
    return Object.fromEntries(names.map((name) => {
      const value = item[name]?.S;
      if (value === undefined) throw new Error(`receipt ${kind} is missing ${name}`);
      return [name, value];
    })) as T;
  }

  return {
    createIntent: (owner, key, intent) => create(owner, key, "intent", intent),
    getIntent: (owner, key) => read<Intent>(owner, key, "intent", ["digest", "requestedAt", "requestedBy"]),
    createSignature: (owner, key, signed) => create(owner, key, "signature", signed),
    getSignature: (owner, key) => read<Signed>(owner, key, "signature", ["signature", "publicKey", "signedAt"]),
  };
}
