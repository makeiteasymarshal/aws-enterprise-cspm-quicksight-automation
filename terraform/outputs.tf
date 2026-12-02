output "kms_key_arn" {
  description = "Customer Managed KMS Key ARN encrypting S3, Firehose, DynamoDB, SQS, and Athena"
  value       = aws_kms_key.cspm_cmk.arn
}

output "cspm_data_lake_bucket" {
  description = "S3 Bucket storing flattened Security Hub findings for Athena & QuickSight"
  value       = aws_s3_bucket.cspm_lake.bucket
}

output "cspm_reports_bucket" {
  description = "S3 Bucket storing Athena results and Executive CSV reports"
  value       = aws_s3_bucket.reports.bucket
}

output "firehose_stream_name" {
  description = "Kinesis Data Firehose delivery stream name"
  value       = aws_kinesis_firehose_delivery_stream.cspm_stream.name
}

output "glue_database_name" {
  description = "AWS Glue Catalog Database name for QuickSight dataset connection"
  value       = aws_glue_catalog_database.cspm_db.name
}

output "glue_table_name" {
  description = "AWS Glue Catalog Table name"
  value       = aws_glue_catalog_table.cspm_findings.name
}

output "athena_workgroup_name" {
  description = "Amazon Athena Workgroup name"
  value       = aws_athena_workgroup.cspm_wg.name
}

output "account_metadata_table" {
  description = "DynamoDB table storing 1,500 member accounts owner & security owner mappings"
  value       = aws_dynamodb_table.account_metadata.name
}

output "alert_history_table" {
  description = "DynamoDB table storing audit log of all dispatched emails"
  value       = aws_dynamodb_table.alert_history.name
}

output "org_collector_lambda_name" {
  description = "Real-time AWS Organizations & Security Hub collector Lambda function name"
  value       = aws_lambda_function.org_inventory_collector.function_name
}

output "step_function_arn" {
  description = "ARN of the Automated Two-Stage CSPM Alert Step Function"
  value       = aws_sfn_state_machine.cspm_alert_workflow.arn
}
output "secrets_manager_arn" {
  description = "AWS Secrets Manager ARN storing encrypted CSPM alert routing configuration"
  value       = aws_secretsmanager_secret.cspm_alert_config.arn
}

output "ssm_parameter_prefix" {
  description = "AWS SSM Parameter Store SecureString prefix for CSPM parameters"
  value       = "/${var.project_name}/prod/"
}
