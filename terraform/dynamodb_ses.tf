resource "aws_dynamodb_table" "account_metadata" {
  name         = "${var.project_name}-account-metadata"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "AccountId"

  attribute {
    name = "AccountId"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.cspm_cmk.arn
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "alert_history" {
  name         = "${var.project_name}-alert-history"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "AlertKey"

  attribute {
    name = "AlertKey"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.cspm_cmk.arn
  }

  ttl {
    attribute_name = "ExpiresAt"
    enabled        = true
  }
}

resource "aws_ses_email_identity" "sender" {
  email = var.sender_email
}

resource "aws_ses_email_identity" "security_team" {
  count = var.security_team_email != var.sender_email ? 1 : 0
  email = var.security_team_email
}

resource "aws_ses_email_identity" "demo_owner" {
  count = (var.demo_owner_recipient_email != var.sender_email && var.demo_owner_recipient_email != var.security_team_email) ? 1 : 0
  email = var.demo_owner_recipient_email
}