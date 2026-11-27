output "api_url" {
  value = aws_apigatewayv2_api.http.api_endpoint
}

output "caller_policy_arn" {
  description = "Attach to the users or roles that may call the API"
  value       = aws_iam_policy.caller.arn
}

output "function_role_name" {
  value = aws_iam_role.function.name
}

output "key_alias" {
  value = aws_kms_alias.signing.name
}
