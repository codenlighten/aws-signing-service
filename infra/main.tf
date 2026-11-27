terraform {
  required_version = ">= 1.9"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { project = var.name, managed-by = "terraform" }
  }
}

data "aws_caller_identity" "current" {}

# --- the signing key -----------------------------------------------------------------------------------------------

resource "aws_kms_key" "signing" {
  #checkov:skip=CKV_AWS_7:KMS cannot rotate asymmetric keys automatically; replacing the key changes the public key.
  description              = "${var.name}: secp256k1 signing key"
  customer_master_key_spec = "ECC_SECG_P256K1"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = var.key_deletion_window_days

  # Who may do what with this key. The account can manage it but is given no right to sign, so an IAM policy elsewhere
  # in the account cannot grant use of the key: only the function's role can, unless someone changes this policy.
  # kms:CreateGrant is left out for the same reason. Whoever may invoke or change the function can still sign through it.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ManageButNotSign"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action = [
          "kms:CancelKeyDeletion", "kms:CreateAlias", "kms:DeleteAlias", "kms:DescribeKey", "kms:DisableKey",
          "kms:EnableKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:GetPublicKey", "kms:ListGrants",
          "kms:ListKeyPolicies", "kms:ListResourceTags", "kms:PutKeyPolicy", "kms:RevokeGrant",
          "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource", "kms:UpdateAlias",
          "kms:UpdateKeyDescription",
        ]
        Resource = "*"
      },
      {
        Sid       = "TheFunctionSignsDigests"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.function.arn }
        Action    = ["kms:Sign"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:SigningAlgorithm" = "ECDSA_SHA_256", "kms:MessageType" = "DIGEST" } }
      },
      {
        Sid       = "TheFunctionReadsThePublicKey"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.function.arn }
        Action    = ["kms:GetPublicKey"]
        Resource  = "*"
      },
    ]
  })
}

resource "aws_kms_alias" "signing" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.signing.key_id
}

# --- receipts ------------------------------------------------------------------------------------------------------

resource "aws_dynamodb_table" "receipts" {
  #checkov:skip=CKV_AWS_119:Encrypted with the AWS owned key. Receipts hold digests, signatures and caller ARNs.
  name                        = "${var.name}-receipts"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "pk"
  range_key                   = "sk"
  deletion_protection_enabled = var.protect_receipts

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
}

# --- the function --------------------------------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "function" {
  #checkov:skip=CKV_AWS_158:Encrypted with the service key. The log holds request ids, routes, status codes and principal ids.
  #checkov:skip=CKV_AWS_338:Retention is a variable; the default keeps a demonstration cheap.
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "function" {
  name = "${var.name}-function"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

# Everything the function may do. No wildcard action, and no permission to change or delete a key, or to update or
# delete an item. PutItem can still overwrite an item: see "Limits" in the README.
resource "aws_iam_role_policy" "function" {
  name = "signing"
  role = aws_iam_role.function.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "SignDigestsOnly"
        Effect   = "Allow"
        Action   = ["kms:Sign"]
        Resource = [aws_kms_key.signing.arn]
        Condition = {
          StringEquals = { "kms:SigningAlgorithm" = "ECDSA_SHA_256", "kms:MessageType" = "DIGEST" }
        }
      },
      {
        Sid      = "ReadPublicKey"
        Effect   = "Allow"
        Action   = ["kms:GetPublicKey"]
        Resource = [aws_kms_key.signing.arn]
      },
      {
        Sid      = "WriteAndReadReceipts"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.receipts.arn]
      },
      {
        Sid      = "WriteOwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = ["${aws_cloudwatch_log_group.function.arn}:*"]
      },
    ]
  })
}

data "archive_file" "function" {
  type        = "zip"
  source_file = "${path.module}/../build/index.cjs"
  output_path = "${path.module}/../build/function.zip"
}

resource "aws_lambda_function" "signing" {
  #checkov:skip=CKV_AWS_116:Invoked synchronously by API Gateway, so there is no event to keep in a dead-letter queue.
  #checkov:skip=CKV_AWS_117:Reaches only AWS APIs; a VPC would add cost without removing access.
  #checkov:skip=CKV_AWS_272:Code signing needs a signing profile outside the scope of this demonstration.
  #checkov:skip=CKV_AWS_173:The environment holds a key id and a table name, no secrets.
  #checkov:skip=CKV_AWS_50:Tracing is left off to keep the permissions to the four statements above.
  #checkov:skip=CKV_AWS_115:Reserved concurrency fails on new accounts with a low limit; the API stage throttles requests.
  function_name    = var.name
  role             = aws_iam_role.function.arn
  runtime          = "nodejs22.x"
  architectures    = ["arm64"]
  handler          = "index.handler"
  filename         = data.archive_file.function.output_path
  source_code_hash = data.archive_file.function.output_base64sha256
  memory_size      = 256
  timeout          = 10

  environment {
    variables = {
      KEY_ID     = aws_kms_key.signing.key_id
      TABLE_NAME = aws_dynamodb_table.receipts.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.function, aws_iam_role_policy.function]
}

# --- the API -------------------------------------------------------------------------------------------------------

resource "aws_apigatewayv2_api" "http" {
  name          = var.name
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "function" {
  api_id                 = aws_apigatewayv2_api.http.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.signing.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "route" {
  for_each = toset(["POST /signatures", "GET /signatures/{key}", "GET /public-key"])

  api_id             = aws_apigatewayv2_api.http.id
  route_key          = each.value
  target             = "integrations/${aws_apigatewayv2_integration.function.id}"
  authorization_type = "AWS_IAM"
}

resource "aws_cloudwatch_log_group" "access" {
  #checkov:skip=CKV_AWS_158:Encrypted with the service key. The log holds request ids, routes, status codes and caller ids.
  #checkov:skip=CKV_AWS_338:Retention is a variable; the default keeps a demonstration cheap.
  name              = "/aws/apigateway/${var.name}"
  retention_in_days = var.log_retention_days
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.http.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_rate_limit  = var.requests_per_second
    throttling_burst_limit = var.request_burst
  }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.access.arn
    format = jsonencode({
      requestId = "$context.requestId", time = "$context.requestTime", route = "$context.routeKey",
      status    = "$context.status", caller = "$context.identity.caller", callerArn = "$context.identity.userArn"
      error     = "$context.authorizer.error"
    })
  }

  depends_on = [aws_apigatewayv2_route.route]
}

resource "aws_lambda_permission" "api" {
  statement_id  = "AllowThisApi"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.signing.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.http.execution_arn}/*/*"
}

# A ready-made permission to call this API. It is not an allow list: any identity in the account whose policies allow
# execute-api:Invoke on it, including through a wildcard, may call it.
resource "aws_iam_policy" "caller" {
  name        = "${var.name}-caller"
  description = "Call the ${var.name} API"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["execute-api:Invoke"]
      Resource = [
        "${aws_apigatewayv2_api.http.execution_arn}/$default/POST/signatures",
        "${aws_apigatewayv2_api.http.execution_arn}/$default/GET/signatures/*",
        "${aws_apigatewayv2_api.http.execution_arn}/$default/GET/public-key",
      ]
    }]
  })
}

# --- watching ------------------------------------------------------------------------------------------------------

resource "aws_cloudwatch_metric_alarm" "errors" {
  #checkov:skip=CKV_AWS_319:Alarm actions need an address to notify; pass alarm_actions to send them somewhere.
  alarm_name          = "${var.name}-function-errors"
  alarm_description   = "The signing function raised an error"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.signing.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "server_errors" {
  alarm_name          = "${var.name}-5xx"
  alarm_description   = "The API answered with a server error"
  namespace           = "AWS/ApiGateway"
  metric_name         = "5xx"
  dimensions          = { ApiId = aws_apigatewayv2_api.http.id }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_actions
}
