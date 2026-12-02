resource "aws_glue_catalog_database" "cspm_db" {
  name        = "enterprise_cspm_db"
  description = "Centralized CSPM Security Findings Database for 1,500 AWS Accounts"
}

resource "aws_glue_catalog_table" "cspm_findings" {
  name          = "cspm_findings"
  database_name = aws_glue_catalog_database.cspm_db.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    "classification"            = "json"
    "projection.enabled"        = "true"
    "projection.year.type"      = "integer"
    "projection.year.range"     = "2024,2030"
    "projection.month.type"     = "integer"
    "projection.month.range"    = "01,12"
    "projection.month.digits"   = "2"
    "projection.day.type"       = "integer"
    "projection.day.range"      = "01,31"
    "projection.day.digits"     = "2"
    "storage.location.template" = "s3://${aws_s3_bucket.cspm_lake.bucket}/findings/year=$${year}/month=$${month}/day=$${day}"
  }

  partition_keys {
    name = "year"
    type = "string"
  }
  partition_keys {
    name = "month"
    type = "string"
  }
  partition_keys {
    name = "day"
    type = "string"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.cspm_lake.bucket}/findings/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      name                  = "JsonSerDe"
      serialization_library = "org.openx.data.jsonserde.JsonSerDe"
      parameters = {
        "ignore.malformed.json" = "true"
      }
    }

    columns {
      name = "finding_id"
      type = "string"
    }
    columns {
      name = "aws_account_id"
      type = "string"
    }
    columns {
      name = "account_name"
      type = "string"
    }
    columns {
      name = "region"
      type = "string"
    }
    columns {
      name = "severity_label"
      type = "string"
    }
    columns {
      name = "severity_normalized"
      type = "int"
    }
    columns {
      name = "compliance_status"
      type = "string"
    }
    columns {
      name = "workflow_status"
      type = "string"
    }
    columns {
      name = "title"
      type = "string"
    }
    columns {
      name = "description"
      type = "string"
    }
    columns {
      name = "resource_type"
      type = "string"
    }
    columns {
      name = "resource_id"
      type = "string"
    }
    columns {
      name = "generator_id"
      type = "string"
    }
    columns {
      name = "remediation_text"
      type = "string"
    }
    columns {
      name = "remediation_url"
      type = "string"
    }
    columns {
      name = "updated_at"
      type = "string"
    }
  }
}

resource "aws_athena_workgroup" "cspm_wg" {
  name          = "${var.project_name}-workgroup"
  force_destroy = true

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true

    result_configuration {
      output_location = "s3://${aws_s3_bucket.reports.bucket}/athena-results/"
      encryption_configuration {
        encryption_option = "SSE_KMS"
        kms_key_arn       = aws_kms_key.cspm_cmk.arn
      }
    }
  }
}