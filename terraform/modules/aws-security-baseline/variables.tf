variable "project_name" {
  description = "Name of the project for resource naming"
  type        = string
  default     = "cloud-security-auditor"
}

variable "tags" {
  description = "Common tags to be applied to all resources"
  type        = map(string)
  default = {
    Project     = "cloud-security-auditor"
    Environment = "security"
    ManagedBy   = "terraform"
  }
}

variable "enable_cloudtrail" {
  description = "Enable CloudTrail for audit logging"
  type        = bool
  default     = true
}

variable "enable_config" {
  description = "Enable AWS Config for compliance monitoring"
  type        = bool
  default     = true
}

variable "enable_password_policy" {
  description = "Enable IAM password policy"
  type        = bool
  default     = true
}

variable "vpc_id" {
  description = "VPC ID for security groups"
  type        = string
  default     = null
}

variable "create_secure_sg" {
  description = "Create a secure default security group"
  type        = bool
  default     = false
}

variable "create_web_sg" {
  description = "Create a web tier security group"
  type        = bool
  default     = false
}

variable "allowed_web_cidr_blocks" {
  description = "CIDR blocks allowed for web tier access"
  type        = list(string)
  default     = ["10.0.0.0/16"]
}

variable "password_policy" {
  description = "IAM password policy configuration"
  type = object({
    minimum_length          = number
    require_lowercase       = bool
    require_numbers         = bool
    require_uppercase       = bool
    require_symbols         = bool
    allow_users_to_change   = bool
    max_age                 = number
    reuse_prevention        = number
  })
  default = {
    minimum_length          = 14
    require_lowercase       = true
    require_numbers         = true
    require_uppercase       = true
    require_symbols         = true
    allow_users_to_change   = true
    max_age                 = 90
    reuse_prevention        = 24
  }
}

variable "cloudtrail_s3_key_prefix" {
  description = "S3 key prefix for CloudTrail logs"
  type        = string
  default     = "cloudtrail/"
}

variable "config_s3_key_prefix" {
  description = "S3 key prefix for Config logs"
  type        = string
  default     = "config/"
}

variable "enable_log_file_validation" {
  description = "Enable CloudTrail log file validation"
  type        = bool
  default     = true
}

variable "include_global_service_events" {
  description = "Include global service events in CloudTrail"
  type        = bool
  default     = true
}

variable "is_multi_region_trail" {
  description = "Make CloudTrail multi-region"
  type        = bool
  default     = true
}

variable "kms_key_deletion_window" {
  description = "KMS key deletion window in days"
  type        = number
  default     = 7
  validation {
    condition     = var.kms_key_deletion_window >= 7 && var.kms_key_deletion_window <= 30
    error_message = "KMS key deletion window must be between 7 and 30 days."
  }
}

variable "enable_kms_key_rotation" {
  description = "Enable automatic KMS key rotation"
  type        = bool
  default     = true
}

variable "s3_bucket_versioning" {
  description = "Enable S3 bucket versioning"
  type        = bool
  default     = true
}

variable "s3_force_destroy" {
  description = "Force destroy S3 buckets (for testing purposes)"
  type        = bool
  default     = false
}

variable "config_delivery_frequency" {
  description = "AWS Config delivery frequency"
  type        = string
  default     = "TwentyFour_Hours"
  validation {
    condition = contains([
      "One_Hour",
      "Three_Hours", 
      "Six_Hours",
      "Twelve_Hours",
      "TwentyFour_Hours"
    ], var.config_delivery_frequency)
    error_message = "Config delivery frequency must be one of: One_Hour, Three_Hours, Six_Hours, Twelve_Hours, TwentyFour_Hours."
  }
}

variable "enable_all_config_rules" {
  description = "Enable all AWS Config managed rules"
  type        = bool
  default     = false
}

variable "config_rules" {
  description = "List of AWS Config rules to enable"
  type        = list(string)
  default = [
    "ENCRYPTED_VOLUMES",
    "S3_BUCKET_PUBLIC_READ_PROHIBITED",
    "S3_BUCKET_PUBLIC_WRITE_PROHIBITED",
    "INCOMING_SSH_DISABLED",
    "ROOT_ACCESS_KEY_CHECK",
    "IAM_USER_MFA_ENABLED",
    "MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS"
  ]
}

variable "enable_guardduty" {
  description = "Enable GuardDuty threat detection"
  type        = bool
  default     = false
}

variable "enable_security_hub" {
  description = "Enable Security Hub"
  type        = bool
  default     = false
}

variable "security_hub_standards" {
  description = "List of Security Hub standards to enable"
  type        = list(string)
  default = [
    "aws-foundational-security-standard",
    "cis-aws-foundations-benchmark",
    "pci-dss"
  ]
}

variable "cloudtrail_event_selectors" {
  description = "CloudTrail event selectors configuration"
  type = list(object({
    read_write_type                 = string
    include_management_events       = bool
    exclude_management_event_sources = list(string)
    data_resources = list(object({
      type   = string
      values = list(string)
    }))
  }))
  default = [
    {
      read_write_type                 = "All"
      include_management_events       = true
      exclude_management_event_sources = []
      data_resources = [
        {
          type   = "AWS::S3::Object"
          values = ["arn:aws:s3:::*/*"]
        }
      ]
    }
  ]
}

variable "enable_insight_selectors" {
  description = "Enable CloudTrail insight selectors"
  type        = bool
  default     = false
}

variable "insight_selector_type" {
  description = "CloudTrail insight selector type"
  type        = string
  default     = "ApiCallRateInsight"
  validation {
    condition     = contains(["ApiCallRateInsight"], var.insight_selector_type)
    error_message = "Insight selector type must be ApiCallRateInsight."
  }
}