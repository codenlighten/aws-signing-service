/** The HTTP surface: routing, input checks and status codes. API Gateway (payload format 2.0) in, response out. */
import { ConflictError, type Caller, type SigningService } from "./service.ts";

export interface ApiEvent {
  routeKey: string;
  headers: Record<string, string | undefined>;
  pathParameters?: Record<string, string | undefined> | undefined;
  body?: string | undefined;
  isBase64Encoded?: boolean | undefined;
  requestContext: { requestId: string; authorizer?: { iam?: { userId?: string; userArn?: string } } | undefined };
}

export interface ApiResponse {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
}

const KEY = /^[A-Za-z0-9._-]{8,64}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const MAX_BODY = 1024;

class BadRequest extends Error {}

function reply(statusCode: number, body: object): ApiResponse {
  return { statusCode, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(body) };
}

const problem = (status: number, message: string, requestId: string) => reply(status, { error: message, requestId });

/**
 * Who API Gateway says is calling. A role's sessions ("AROA…:session") share one owner, the role. Every other
 * identity keeps its whole id: federated users are "account:name", so cutting at ":" would merge them.
 * This reads the event; it does not prove anything. See "Limits" in the README on direct invocation.
 */
export function callerOf(event: ApiEvent): Caller | undefined {
  const iam = event.requestContext.authorizer?.iam;
  const id = iam?.userId;
  if (!id || !/^[A-Za-z0-9:_+=,.@-]+$/.test(id) || !iam.userArn) return undefined;
  const role = /^(AROA[A-Z0-9]+):/.exec(id)?.[1];
  return { owner: role ?? id, arn: iam.userArn };
}

function idempotencyKey(value: string | undefined): string {
  if (!value || !KEY.test(value)) throw new BadRequest("Idempotency-Key must be 8 to 64 letters, digits, '.', '_' or '-'");
  return value;
}

function digestFrom(event: ApiEvent): string {
  const raw = event.isBase64Encoded ? Buffer.from(event.body ?? "", "base64").toString("utf8") : (event.body ?? "");
  if (raw.length > MAX_BODY) throw new BadRequest("the body is too large");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new BadRequest("the body must be JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new BadRequest("the body must be a JSON object");
  const { digest, ...rest } = parsed as Record<string, unknown>;
  if (Object.keys(rest).length > 0) throw new BadRequest(`unknown field: ${Object.keys(rest).join(", ")}`);
  if (typeof digest !== "string" || !DIGEST.test(digest)) throw new BadRequest("digest must be 64 lower-case hexadecimal characters (a SHA-256 digest)");
  return digest;
}

export function router(service: SigningService, log: (line: Record<string, unknown>) => void) {
  async function route(event: ApiEvent, caller: Caller): Promise<ApiResponse> {
    const { requestId } = event.requestContext;
    switch (event.routeKey) {
      case "POST /signatures": {
        const key = idempotencyKey(event.headers["idempotency-key"]);
        const { receipt, replayed } = await service.sign(caller, key, digestFrom(event));
        return reply(replayed ? 200 : 201, receipt);
      }
      case "GET /signatures/{key}": {
        const found = await service.receipt(caller, idempotencyKey(event.pathParameters?.["key"]));
        if (found === undefined) return problem(404, "no receipt for this key", requestId);
        return found === "pending" ? reply(202, { status: "pending" }) : reply(200, found);
      }
      case "GET /public-key":
        return reply(200, { publicKey: Buffer.from(await service.publicKey()).toString("hex"), curve: "secp256k1" });
      default:
        return problem(404, "no such route", requestId);
    }
  }

  return async function handle(event: ApiEvent): Promise<ApiResponse> {
    const { requestId } = event.requestContext;
    let response: ApiResponse;
    // API Gateway refuses unsigned requests. If a route were ever left open, its events would carry no identity.
    const caller = callerOf(event);
    if (!caller) {
      response = problem(401, "no IAM identity on the request", requestId);
    } else {
      try {
        response = await route(event, caller);
      } catch (error) {
        if (error instanceof BadRequest) response = problem(400, error.message, requestId);
        else if (error instanceof ConflictError) response = problem(409, error.message, requestId);
        else {
          // the detail goes to the log only
          log({ level: "error", requestId, error: error instanceof Error ? `${error.name}: ${error.message}` : String(error) });
          response = problem(500, "the request could not be completed", requestId);
        }
      }
    }
    log({ level: "info", requestId, route: event.routeKey, status: response.statusCode, owner: caller?.owner });
    return response;
  };
}
