resource "aws_secretsmanager_secret" "cspm_alert_config" {
  name                    = "${var.project_name}/prod/alert-routing-config"
  description             = "Encrypted production CSPM SES sender, Security Team, and QuickSight dashboard configuration"
  kms_key_id              = aws_kms_key.cspm_cmk.arn
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "cspm_alert_config" {
  secret_id = aws_secretsmanager_secret.cspm_alert_config.id
  secret_string = jsonencode({
    sender_email               = var.sender_email
    security_team_email        = var.security_team_email
    demo_owner_recipient_email = var.demo_owner_recipient_email
    quicksight_dashboard_url   = var.quicksight_dashboard_url
    max_critical_test_emails   = var.max_critical_test_emails
  })
}

resource "aws_ssm_parameter" "sender_email" {
  name        = "/${var.project_name}/prod/sender_email"
  description = "Verified Amazon SES sender identity"
  type        = "SecureString"
  key_id      = aws_kms_key.cspm_cmk.arn
  value       = var.sender_email
}

resource "aws_ssm_parameter" "security_team_email" {
  name        = "/${var.project_name}/prod/security_team_email"
  description = "Central Security Operations Team recipient email"
  type        = "SecureString"
  key_id      = aws_kms_key.cspm_cmk.arn
  value       = var.security_team_email
}
