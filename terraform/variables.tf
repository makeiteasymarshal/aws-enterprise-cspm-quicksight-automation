variable "aws_region" {
  description = "AWS Region for Centralized Security Account"
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Prefix for all CSPM enterprise resources"
  type        = string
  default     = "enterprise-cspm"
}

variable "sender_email" {
  description = "Verified SES sender email address"
  type        = string
}

variable "security_team_email" {
  description = "Central Security Team email address (Stage 1 recipient)"
  type        = string
}

variable "demo_owner_recipient_email" {
  description = "Your personal testing email address to receive Top 5 Critical Account alerts"
  type        = string
}

variable "max_critical_test_emails" {
  description = "Maximum number of CRITICAL priority account emails to send to demo_owner_recipient_email during testing"
  type        = number
  default     = 5
}

variable "quicksight_dashboard_url" {
  description = "Amazon QuickSight Centralized CSPM Dashboard URL"
  type        = string
  default     = "https://ap-south-1.quicksight.aws.amazon.com/sn/start/dashboards"
}

variable "daily_schedule_expression" {
  description = "EventBridge cron expression for daily automated CSPM workflow"
  type        = string
  default     = "cron(0 8 * * ? *)"
}