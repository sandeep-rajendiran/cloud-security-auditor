output "cloudtrail_arn" {
  description = "ARN of the CloudTrail"
  value       = var.enable_cloudtrail ? aws_cloudtrail.security_audit_trail[0].arn : null
}

output "cloudtrail_s3_bucket" {
  description = "S3 bucket name for CloudTrail logs"
  value       = var.enable_cloudtrail ? aws_s3_bucket.cloudtrail_logs[0].bucket : null
}

output "cloudtrail_kms_key_id" {
  description = "KMS key ID for CloudTrail encryption"
  value       = var.enable_cloudtrail ? aws_kms_key.cloudtrail[0].key_id : null
}

output "config_configuration_recorder_name" {
  description = "Name of the Config configuration recorder"
  value       = var.enable_config ? aws_config_configuration_recorder.security_recorder[0].name : null
}

output "config_s3_bucket" {
  description = "S3 bucket name for Config logs"
  value       = var.enable_config ? aws_s3_bucket.config_logs[0].bucket : null
}

output "config_delivery_channel_name" {
  description = "Name of the Config delivery channel"
  value       = var.enable_config ? aws_config_delivery_channel.security_delivery_channel[0].name : null
}

output "secure_security_group_id" {
  description = "ID of the secure default security group"
  value       = var.create_secure_sg ? aws_security_group.secure_default[0].id : null
}

output "web_tier_security_group_id" {
  description = "ID of the web tier security group"
  value       = var.create_web_sg ? aws_security_group.web_tier[0].id : null
}

output "config_rules" {
  description = "List of enabled Config rules"
  value = var.enable_config ? [
    aws_config_config_rule.encrypted_volumes[0].name,
    aws_config_config_rule.s3_bucket_public_read_prohibited[0].name,
    aws_config_config_rule.s3_bucket_public_write_prohibited[0].name,
    aws_config_config_rule.security_group_ssh_check[0].name
  ] : []
}

output "iam_password_policy_enabled" {
  description = "Whether IAM password policy is enabled"
  value       = var.enable_password_policy
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID"
  value       = var.enable_guardduty ? aws_guardduty_detector.security_detector[0].id : null
}

output "guardduty_s3_bucket" {
  description = "S3 bucket name for GuardDuty findings"
  value       = var.enable_guardduty ? aws_s3_bucket.guardduty_findings[0].bucket : null
}

output "guardduty_kms_key_id" {
  description = "KMS key ID for GuardDuty encryption"
  value       = var.enable_guardduty ? aws_kms_key.guardduty[0].key_id : null
}

output "security_hub_arn" {
  description = "Security Hub ARN"
  value       = var.enable_security_hub ? aws_securityhub_account.security_hub[0].arn : null
}

output "security_hub_enabled_standards" {
  description = "List of enabled Security Hub standards"
  value       = var.enable_security_hub ? var.security_hub_standards : []
}

output "security_hub_insights" {
  description = "Security Hub custom insights"
  value = var.enable_security_hub ? {
    critical_findings      = aws_securityhub_insight.critical_findings[0].arn
    high_findings_by_service = aws_securityhub_insight.high_findings_by_service[0].arn
    compliance_failures    = aws_securityhub_insight.compliance_failures[0].arn
  } : {}
}

output "security_baseline_summary" {
  description = "Summary of security baseline configuration"
  value = {
    cloudtrail_enabled       = var.enable_cloudtrail
    config_enabled          = var.enable_config
    password_policy_enabled = var.enable_password_policy
    secure_sg_created       = var.create_secure_sg
    web_sg_created          = var.create_web_sg
    guardduty_enabled       = var.enable_guardduty
    security_hub_enabled    = var.enable_security_hub
    project_name            = var.project_name
    region                  = data.aws_region.current.name
    account_id              = data.aws_caller_identity.current.account_id
  }
}