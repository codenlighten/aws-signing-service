/** Lambda entry point: reads configuration and connects the AWS clients. */
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";
import { router, type ApiEvent, type ApiResponse } from "./http.ts";
import { kmsSigner } from "./kms.ts";
import { signingService } from "./service.ts";
import { dynamoStore } from "./store.ts";

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`environment variable ${name} is not set`);
  return value;
}

let handle: ((event: ApiEvent) => Promise<ApiResponse>) | undefined;

export async function handler(event: ApiEvent): Promise<ApiResponse> {
  handle ??= router(
    signingService(kmsSigner(new KMSClient({}), required("KEY_ID")), dynamoStore(new DynamoDBClient({}), required("TABLE_NAME"))),
    (line) => { console.log(JSON.stringify(line)); },
  );
  return handle(event);
}
