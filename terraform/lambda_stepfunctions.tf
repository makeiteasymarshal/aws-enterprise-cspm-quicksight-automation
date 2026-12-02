data "archive_file" "org_collector_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/org_inventory_collector"
  output_path = "${path.module}/builds/org_inventory_collector.zip"
}

data "archive_file" "firehose_transformer_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/firehose_transformer"
  output_path = "${path.module}/builds/firehose_transformer.zip"
}

data "archive_file" "severity_aggregator_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/severity_aggregator"
  output_path = "${path.module}/builds/severity_aggregator.zip"
}

data "archive_file" "email_dispatcher_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/email_dispatcher"
  output_path = "${path.module}/builds/email_dispatcher.zip"
}

resource "aws_cloudwatch_log_group" "org_collector_logs" {
  name              = "/aws/lambda/${var.project_name}-org-inventory-collector"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.cspm_cmk.arn
}

resource "aws_cloudwatch_log_group" "firehose_transformer_logs" {
  name              = "/aws/lambda/${var.project_name}-firehose-transformer"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.cspm_cmk.arn
}

resource "aws_cloudwatch_log_group" "severity_aggregator_logs" {
  name              = "/aws/lambda/${var.project_name}-severity-aggregator"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.cspm_cmk.arn
}

resource "aws_cloudwatch_log_group" "email_dispatcher_logs" {
  name              = "/aws/lambda/${var.project_name}-email-dispatcher"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.cspm_cmk.arn
}

resource "aws_cloudwatch_log_group" "sfn_logs" {
  name              = "/aws/vendedlogs/states/${var.project_name}-alert-workflow"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.cspm_cmk.arn
}

# 1. Real-Time AWS Organizations & Security Hub Collector Lambda
resource "aws_lambda_function" "org_inventory_collector" {
  filename         = data.archive_file.org_collector_zip.output_path
  function_name    = "${var.project_name}-org-inventory-collector"
  role             = aws_iam_role.cspm_lambda_role.arn
  handler          = "lambda_function.lambda_handler"
  source_code_hash = data.archive_file.org_collector_zip.output_base64sha256
  runtime          = "python3.12"
  timeout          = 300
  memory_size      = 512
  depends_on       = [aws_cloudwatch_log_group.org_collector_logs]

  dead_letter_config {
    target_arn = aws_sqs_queue.lambda_dlq.arn
  }

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = {
      ACCOUNT_METADATA_TABLE = aws_dynamodb_table.account_metadata.name
      CSPM_LAKE_BUCKET       = aws_s3_bucket.cspm_lake.bucket
      REPORTS_BUCKET         = aws_s3_bucket.reports.bucket
      KMS_KEY_ARN            = aws_kms_key.cspm_cmk.arn
    }
  }
}

# 2. Firehose ASFF Transformer Lambda
resource "aws_lambda_function" "firehose_transformer" {
  filename         = data.archive_file.firehose_transformer_zip.output_path
  function_name    = "${var.project_name}-firehose-transformer"
  role             = aws_iam_role.cspm_lambda_role.arn
  handler          = "lambda_function.lambda_handler"
  source_code_hash = data.archive_file.firehose_transformer_zip.output_base64sha256
  runtime          = "python3.12"
  timeout          = 60
  memory_size      = 256
  depends_on       = [aws_cloudwatch_log_group.firehose_transformer_logs]

  tracing_config {
    mode = "Active"
  }
}

# 3. Severity Aggregator Lambda
resource "aws_lambda_function" "severity_aggregator" {
  filename         = data.archive_file.severity_aggregator_zip.output_path
  function_name    = "${var.project_name}-severity-aggregator"
  role             = aws_iam_role.cspm_lambda_role.arn
  handler          = "lambda_function.lambda_handler"
  source_code_hash = data.archive_file.severity_aggregator_zip.output_base64sha256
  runtime          = "python3.12"
  timeout          = 300
  memory_size      = 512
  depends_on       = [aws_cloudwatch_log_group.severity_aggregator_logs]

  dead_letter_config {
    target_arn = aws_sqs_queue.lambda_dlq.arn
  }

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = {
      ATHENA_DATABASE  = aws_glue_catalog_database.cspm_db.name
      ATHENA_TABLE     = aws_glue_catalog_table.cspm_findings.name
      ATHENA_WORKGROUP = aws_athena_workgroup.cspm_wg.name
      REPORTS_BUCKET   = aws_s3_bucket.reports.bucket
      KMS_KEY_ARN      = aws_kms_key.cspm_cmk.arn
    }
  }
}

# 4. Two-Stage Email Dispatcher Lambda
resource "aws_lambda_function" "email_dispatcher" {
  filename         = data.archive_file.email_dispatcher_zip.output_path
  function_name    = "${var.project_name}-email-dispatcher"
  role             = aws_iam_role.cspm_lambda_role.arn
  handler          = "lambda_function.lambda_handler"
  source_code_hash = data.archive_file.email_dispatcher_zip.output_base64sha256
  runtime          = "python3.12"
  timeout          = 300
  memory_size      = 512
  depends_on       = [aws_cloudwatch_log_group.email_dispatcher_logs]

  dead_letter_config {
    target_arn = aws_sqs_queue.lambda_dlq.arn
  }

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = {
      REPORTS_BUCKET             = aws_s3_bucket.reports.bucket
      ACCOUNT_METADATA_TABLE     = aws_dynamodb_table.account_metadata.name
      ALERT_HISTORY_TABLE        = aws_dynamodb_table.alert_history.name
      SENDER_EMAIL               = var.sender_email
      SECURITY_TEAM_EMAIL        = var.security_team_email
      DEMO_OWNER_RECIPIENT_EMAIL = var.demo_owner_recipient_email
      MAX_CRITICAL_TEST_EMAILS   = tostring(var.max_critical_test_emails)
      QUICKSIGHT_DASHBOARD_URL   = var.quicksight_dashboard_url
    }
  }
}

# 5. AWS Step Functions State Machine
resource "aws_sfn_state_machine" "cspm_alert_workflow" {
  name     = "${var.project_name}-alert-workflow"
  role_arn = aws_iam_role.step_functions_role.arn

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn_logs.arn}:*"
    include_execution_data = true
    level                  = "ERROR"
  }

  tracing_configuration {
    enabled = true
  }

  definition = jsonencode({
    Comment = "Enterprise CSPM 1500 Accounts Severity Classification & Two-Stage Automated Email Workflow"
    StartAt = "AggregateFindingsBySeverity"
    States = {
      AggregateFindingsBySeverity = {
        Type     = "Task"
        Resource = aws_lambda_function.severity_aggregator.arn
        Retry = [{
          ErrorEquals     = ["States.TaskFailed"]
          IntervalSeconds = 5
          MaxAttempts     = 2
          BackoffRate     = 2.0
        }]
        Next = "CheckFindingsExist"
      }

      CheckFindingsExist = {
        Type = "Choice"
        Choices = [{
          Variable           = "$.total_findings"
          NumericGreaterThan = 0
          Next               = "Stage1NotifyCentralSecurityTeam"
        }]
        Default = "NoActiveFindingsEnd"
      }

      NoActiveFindingsEnd = {
        Type = "Succeed"
      }

      Stage1NotifyCentralSecurityTeam = {
        Type     = "Task"
        Resource = aws_lambda_function.email_dispatcher.arn
        Parameters = {
          "mode"          = "SECURITY_TEAM"
          "payload_key.$" = "$.payload_key"
          "csv_url.$"     = "$.csv_url"
          "summary.$"     = "$.summary"
        }
        ResultPath = "$.stage1_result"
        Retry = [{
          ErrorEquals     = ["States.TaskFailed"]
          IntervalSeconds = 5
          MaxAttempts     = 2
          BackoffRate     = 2.0
        }]
        Next = "Stage2NotifyAccountAndSecurityOwners"
      }

      Stage2NotifyAccountAndSecurityOwners = {
        Type     = "Task"
        Resource = aws_lambda_function.email_dispatcher.arn
        Parameters = {
          "mode"          = "ACCOUNT_OWNERS"
          "payload_key.$" = "$.payload_key"
          "summary.$"     = "$.summary"
        }
        ResultPath = "$.stage2_result"
        Retry = [{
          ErrorEquals     = ["States.TaskFailed"]
          IntervalSeconds = 5
          MaxAttempts     = 2
          BackoffRate     = 2.0
        }]
        End = true
      }
    }
  })
}

# 6. Daily EventBridge Trigger for Step Functions
resource "aws_cloudwatch_event_rule" "daily_cspm_schedule" {
  name                = "${var.project_name}-daily-workflow-trigger"
  description         = "Triggers Enterprise CSPM Severity Classification & Email Workflow daily"
  schedule_expression = var.daily_schedule_expression
}

resource "aws_cloudwatch_event_target" "step_functions_daily_target" {
  rule      = aws_cloudwatch_event_rule.daily_cspm_schedule.name
  target_id = "TriggerCSPMAlertWorkflow"
  arn       = aws_sfn_state_machine.cspm_alert_workflow.arn
  role_arn  = aws_iam_role.eb_sfn_trigger_role.arn
}

# 7. Daily EventBridge Trigger for Real-Time AWS Organizations Inventory Collector
resource "aws_cloudwatch_event_rule" "daily_org_sync" {
  name                = "${var.project_name}-daily-org-inventory-sync"
  description         = "Syncs real-time AWS Organizations member accounts and owner tags to DynamoDB & S3"
  schedule_expression = "cron(30 7 * * ? *)"
}

resource "aws_cloudwatch_event_target" "org_collector_target" {
  rule      = aws_cloudwatch_event_rule.daily_org_sync.name
  target_id = "InvokeRealTimeOrgCollector"
  arn       = aws_lambda_function.org_inventory_collector.arn
}

resource "aws_lambda_permission" "allow_eb_org_collector" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.org_inventory_collector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily_org_sync.arn
}