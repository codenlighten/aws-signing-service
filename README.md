# aws-signing-service

A small API that signs SHA-256 digests with a secp256k1 key held in AWS KMS. It shows how to put a signing key behind
AWS identity and permissions, in Terraform and TypeScript, with tests that need no AWS account.

**Status:** run once on a real AWS account on 2026-11-27, then removed. [Results](#run-on-aws) below. Nothing is left
running.

```
caller ──SigV4──▶ API Gateway (IAM auth, throttled)
                       │
                       ▼
                   Lambda ──kms:Sign──▶ KMS key (never leaves KMS)
                       │
                       └──▶ DynamoDB: intent, then signature (conditional writes)
```

## Run it

```bash
npm ci && npm test                 # no AWS account needed
npm run build && terraform -chdir=infra init && terraform -chdir=infra test
```

`npm test` runs the database tests only when `DYNAMODB_ENDPOINT` points at
[DynamoDB Local](https://hub.docker.com/r/amazon/dynamodb-local); CI always does.

## What this shows

* **The key's policy decides who can use it.** The account may manage the key but is given no right to sign, so an
  administrator-style IAM policy elsewhere cannot grant it without first changing the key's own policy. The function's
  role may sign SHA-256 digests and read the public key (`infra/main.tf`).
* **Least privilege, tested.** The function has six actions on three named resources. `terraform test` fails if an
  action is added, a route is opened, or the account gains the right to sign.
* **Signatures other systems accept.** KMS may return the high form of `s`, which Bitcoin-family networks reject and
  which allows a second valid signature. Every signature is converted to the low form and verified against the public
  key before it is returned.
* **Safe retries.** A request carries an `Idempotency-Key`. Repeats return the first signature; the same key with
  another digest is refused; twenty simultaneous repeats hand out one signature.
* **A record before the key is used.** The request is written first. If that write fails, nothing is signed.

## API

All routes require a request signed with AWS credentials (SigV4).

| Request | Answer |
|---|---|
| `POST /signatures`, header `Idempotency-Key`, body `{"digest": "<64 hex>"}` | `201` new signature, `200` repeat, `409` key reused for another digest, `400` malformed |
| `GET /signatures/{key}` | `200` receipt, `202` requested but not yet signed, `404` none for this caller |
| `GET /public-key` | the compressed secp256k1 public key |

Receipts are private to the caller. All sessions of one IAM role count as one caller; IAM users and federated users are
each their own.

## Deploy, check, remove

This creates billable resources in your account (see Cost).

```bash
npm ci && npm run build
terraform -chdir=infra init && terraform -chdir=infra apply
API_URL=$(terraform -chdir=infra output -raw api_url) AWS_REGION=us-east-1 npm run live-check
terraform -chdir=infra destroy     # the KMS key is then deleted after a 7-day waiting period
```

The identity running `live-check` needs permission to call the API: attach the policy in the `caller_policy_arn`
output, unless it already has `execute-api:Invoke`.

To check a receipt without AWS, with a public key you obtained earlier by a route you trust:

```bash
npm run verify-receipt -- receipt.json <public key hex>
```

## Cost

At the time of writing, AWS lists a KMS key at $1 a month, and signing with an elliptic-curve key at about $0.15 per
10,000 requests, outside the free tier. The other services are billed by use and cost little at demonstration volume.
Prices change and differ by region: check the AWS pricing pages before applying.

## Run on AWS

One run in `us-east-1`, commit `2cc9064`; the resources existed for about four minutes.

| Check | Observed |
|---|---|
| `terraform apply`, then a second `plan` | 18 resources created; no changes |
| `npm run live-check` | 14 of 14 pass: unsigned requests 403, signature verifies offline and is low-`s`, repeats and conflicts behave as described |
| `kms:Sign` called directly by the account's root identity | refused (`AccessDenied`) |
| The same identity granting itself signing (`kms:CreateGrant`) | refused |
| IAM policy simulator on the function's role | digest signing allowed; raw messages, other algorithms, key deletion, item delete, update and scan denied |
| Invoking the function directly with an invented identity | **it signed**, as "Limits" says |
| 80 simultaneous requests | 73 answered, 7 throttled (`429`) |
| Logs | access log names signed callers; no function errors |
| CloudTrail event history | the successful `Sign` calls and the refused one appear within minutes |
| Cold starts (3) | 252 to 339 ms initialisation; at most 105 MB of memory used in 85 invocations |
| `terraform destroy` | 18 destroyed. The key waits 7 days before deletion; AWS keeps a backup of the deleted table for 35 days |

Not tested there: two different callers (only one identity was used), and the role's limits by actually acting as the
role.

## Tests and deliberate breaks

30 Node tests and 4 Terraform tests. Each change below was made on purpose and the named tests failed:

| Break | Caught by |
|---|---|
| Skip the low-`s` conversion | signing and receipt tests |
| Use the key before recording the request | order and conflict tests |
| Remove the conditional write | DynamoDB Local tests |
| Accept a reused key for another digest | conflict test |
| Give all callers one owner | receipt privacy test |
| Cut every identity at ":" (merging federated users) | federated privacy test |
| Let the function delete items | `terraform test` |
| Open one route | `terraform test` |
| Give the account the right to sign | `terraform test` |

## Limits

* **It signs whatever digest it is given.** It cannot know what the digest stands for. Anyone allowed to call it can
  obtain a signature on anything.
* **Permission to invoke or change the function is permission to sign.** An identity with `lambda:InvokeFunction` can
  call the function directly with an invented caller identity, and one that can change its code or role can do anything
  it can. Control those permissions as you would the key.
* **Who may call is decided by IAM,** not by an allow list here: any identity allowed `execute-api:Invoke` on the API.
* **Receipts are not tamper-proof.** The code writes each item once, but the function's `PutItem` permission could
  overwrite one. For evidence, send records to storage that this function cannot rewrite.
* **Receipts do not record every use of the key.** A retry or simultaneous repeat can sign more than once while one
  signature is recorded. AWS CloudTrail records each KMS call; this configuration does not set up long-term retention.
* A role's sessions share receipts.
* The consistent read used after a refused write is not exercised: DynamoDB Local is always consistent.
* One region, one key, no key rotation (KMS cannot rotate asymmetric keys automatically), no custom domain, and alarms
  notify nobody until `alarm_actions` is set.
* Static checks (checkov) have 13 exceptions, each explained beside its resource.
* Not independently audited.

## Dependencies

AWS SDK for JavaScript, [`@noble/curves`](https://github.com/paulmillr/noble-curves) for secp256k1, and Terraform's
AWS and archive providers. MIT licence.
