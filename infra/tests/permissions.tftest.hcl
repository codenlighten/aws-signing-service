# Runs without an AWS account: both providers are mocked. It checks what the configuration would grant.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111122223333:key/signing", key_id = "signing" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/receipts" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:function" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/function", id = "function" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { invoke_arn = "arn:aws:apigateway:us-east-1:lambda:path/functions/arn:aws:lambda:us-east-1:111122223333:function:f/invocations" }
  }
  mock_resource "aws_apigatewayv2_api" {
    defaults = { execution_arn = "arn:aws:execute-api:us-east-1:111122223333:api", api_endpoint = "https://api.example.com" }
  }
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::111122223333:policy/caller" }
  }
}

mock_provider "archive" {
  mock_data "archive_file" {
    defaults = { output_path = "function.zip", output_base64sha256 = "bW9jaw==" }
  }
}

run "the_function_can_do_only_what_it_needs" {
  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.function.policy).Statement : s.Action])) == toset([
      "kms:Sign", "kms:GetPublicKey", "dynamodb:GetItem", "dynamodb:PutItem", "logs:CreateLogStream", "logs:PutLogEvents",
    ])
    error_message = "The function's permissions changed."
  }
  assert {
    condition     = alltrue([for s in jsondecode(aws_iam_role_policy.function.policy).Statement : s.Effect == "Allow" && alltrue([for r in s.Resource : r != "*"])])
    error_message = "A statement applies to every resource."
  }
  assert {
    condition = one([for s in jsondecode(aws_iam_role_policy.function.policy).Statement : s if contains(s.Action, "kms:Sign")]).Condition.StringEquals == {
      "kms:SigningAlgorithm" = "ECDSA_SHA_256", "kms:MessageType" = "DIGEST"
    }
    error_message = "Signing is no longer limited to SHA-256 digests."
  }
}

run "only_the_function_may_sign" {
  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.signing.policy).Statement :
      s.Principal.AWS == aws_iam_role.function.arn
      if length(setintersection(toset(s.Action), toset(["kms:Sign", "kms:CreateGrant", "kms:*", "kms:Create*"]))) > 0
    ])
    error_message = "Someone other than the function could sign, or could grant signing."
  }
  assert {
    condition     = length([for s in jsondecode(aws_kms_key.signing.policy).Statement : s if contains(s.Action, "kms:Sign")]) == 1
    error_message = "There should be exactly one statement that allows signing."
  }
  assert {
    condition     = alltrue([for s in jsondecode(aws_kms_key.signing.policy).Statement : alltrue([for a in s.Action : !strcontains(a, "*")])])
    error_message = "The key policy uses a wildcard action."
  }
  assert {
    condition     = anytrue([for s in jsondecode(aws_kms_key.signing.policy).Statement : contains(s.Action, "kms:PutKeyPolicy") && endswith(s.Principal.AWS, ":root")])
    error_message = "The account could no longer change the key policy: the key would be unmanageable."
  }
}

run "every_route_requires_a_signed_request" {
  assert {
    condition     = length(aws_apigatewayv2_route.route) == 3 && alltrue([for r in aws_apigatewayv2_route.route : r.authorization_type == "AWS_IAM"])
    error_message = "A route is open, or the routes changed."
  }
  assert {
    condition     = alltrue([for r in jsondecode(aws_iam_policy.caller.policy).Statement[0].Resource : strcontains(r, "/$default/")])
    error_message = "The caller policy allows more than this stage."
  }
}

run "the_key_and_the_receipts_are_set_up_as_described" {
  assert {
    condition     = aws_kms_key.signing.customer_master_key_spec == "ECC_SECG_P256K1" && aws_kms_key.signing.key_usage == "SIGN_VERIFY"
    error_message = "The key is not a secp256k1 signing key."
  }
  assert {
    condition     = one(aws_dynamodb_table.receipts.point_in_time_recovery).enabled
    error_message = "Receipts cannot be recovered to an earlier point in time."
  }
  assert {
    condition     = aws_apigatewayv2_stage.default.default_route_settings != null
    error_message = "The API is not throttled."
  }
}
