/**
 * The same receipt rules are checked against the in-memory stand-in and, when DYNAMODB_ENDPOINT is set, against
 * DynamoDB Local. CI sets REQUIRE_DYNAMODB so that a missing database fails the run instead of being skipped.
 */
import { randomUUID } from "node:crypto";
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { CreateTableCommand, DeleteTableCommand, DynamoDBClient, GetItemCommand } from "@aws-sdk/client-dynamodb";
import { signingService } from "../src/service.ts";
import { dynamoStore, type ReceiptStore } from "../src/store.ts";
import { localSigner, memoryStore } from "./fakes.ts";

const endpoint = process.env["DYNAMODB_ENDPOINT"];
if (!endpoint && process.env["REQUIRE_DYNAMODB"]) throw new Error("REQUIRE_DYNAMODB is set but DYNAMODB_ENDPOINT is not");

const intent = { digest: "a".repeat(64), requestedAt: "2026-01-01T00:00:00.000Z", requestedBy: "arn:one" };
const signed = { signature: "30", publicKey: "02", signedAt: "2026-01-01T00:00:01.000Z" };

function rules(store: () => ReceiptStore) {
  test("the first intent wins and is never changed", async () => {
    const key = randomUUID();
    assert.equal(await store().createIntent("alice", key, intent), true);
    assert.equal(await store().createIntent("alice", key, { ...intent, digest: "b".repeat(64) }), false);
    assert.deepEqual(await store().getIntent("alice", key), intent);
  });

  test("the first signature wins and is never changed", async () => {
    const key = randomUUID();
    assert.equal(await store().createSignature("alice", key, signed), true);
    assert.equal(await store().createSignature("alice", key, { ...signed, signature: "31" }), false);
    assert.deepEqual(await store().getSignature("alice", key), signed);
  });

  test("the same key belonging to another owner is a different receipt", async () => {
    const key = randomUUID();
    await store().createIntent("alice", key, intent);
    assert.equal(await store().getIntent("bob", key), undefined);
    assert.equal(await store().createIntent("bob", key, intent), true);
  });

  test("twenty simultaneous requests with one key hand out one signature", async () => {
    const { signer, signed: used } = localSigner({ highS: true });
    const service = signingService(signer, store());
    const key = randomUUID();
    const caller = { owner: "alice", arn: "arn:one" };
    const results = await Promise.all(Array.from({ length: 20 }, () => service.sign(caller, key, "c".repeat(64))));
    assert.equal(new Set(results.map((r) => r.receipt.signature)).size, 1);
    assert.equal(results.filter((r) => !r.replayed).length, 1);
    assert.ok(used.length >= 1 && used.length <= 20);
  });
}

describe("receipts in memory", () => {
  const store = memoryStore();
  rules(() => store);
});

describe("receipts in DynamoDB Local", { skip: endpoint ? false : "DYNAMODB_ENDPOINT is not set" }, () => {
  const table = `receipts-test-${randomUUID()}`;
  const client = new DynamoDBClient({ endpoint: endpoint ?? "", region: "us-east-1", credentials: { accessKeyId: "local", secretAccessKey: "local" } });

  before(async () => {
    await client.send(new CreateTableCommand({
      TableName: table, BillingMode: "PAY_PER_REQUEST",
      AttributeDefinitions: [{ AttributeName: "pk", AttributeType: "S" }, { AttributeName: "sk", AttributeType: "S" }],
      KeySchema: [{ AttributeName: "pk", KeyType: "HASH" }, { AttributeName: "sk", KeyType: "RANGE" }],
    }));
  });
  after(async () => {
    await client.send(new DeleteTableCommand({ TableName: table }));
    client.destroy();
  });

  rules(() => dynamoStore(client, table));

  test("items are stored under the owner and the key", async () => {
    const key = randomUUID();
    await dynamoStore(client, table).createIntent("alice", key, intent);
    const out = await client.send(new GetItemCommand({ TableName: table, Key: { pk: { S: `alice#${key}` }, sk: { S: "intent" } } }));
    assert.equal(out.Item?.["requestedBy"]?.S, "arn:one");
  });

  test("a database error is not mistaken for an existing receipt", async () => {
    await assert.rejects(dynamoStore(client, "no-such-table").createIntent("alice", "k".repeat(8), intent), /ResourceNotFound|non-existent/i);
  });
});
