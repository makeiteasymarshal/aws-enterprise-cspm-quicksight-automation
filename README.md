# Enterprise Multi-Account CSPM Dashboard & Automated Two-Stage Alerting (1,500 AWS Accounts)

## Overview
A production-grade Cloud Security Posture Management (CSPM) architecture built on AWS to centralize security findings across **1,500 AWS Member Accounts**, visualize compliance posture in **Amazon QuickSight**, and orchestrate **two-stage automated email notifications** via **AWS Step Functions, Python (Boto3), DynamoDB, and Amazon SES**.

## Architecture Highlights
- **Real-Time Ingestion & Data Lake:** AWS Security Hub -> EventBridge (with SQS DLQ) -> Kinesis Data Firehose -> Python ASFF Transformer Lambda -> KMS-Encrypted Amazon S3 Data Lake (`year/month/day` partitioning).
- **Analytics & QuickSight Visualization:** AWS Glue Data Catalog (Partition Projection) + Amazon Athena Views + Amazon QuickSight SPICE Dashboard (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW` breakdown).
- **Two-Stage Automated Alert Workflow (Step Functions):**
  - **Stage 1:** Sends consolidated Executive Digest + QuickSight Dashboard Link + 7-Day Presigned CSV Report to the **Central Security Team**.
  - **Stage 2:** Looks up account-level `AccountOwnerEmail` and `SecurityOwnerEmail` from DynamoDB (`1,500 accounts`), enforces daily deduplication, and dispatches filtered vulnerability reports with SLA timelines.
- **Enterprise Security Controls:** Customer-Managed KMS Key (CMK) encryption across S3, Firehose, DynamoDB, SQS, Athena, and CloudWatch Logs; strict S3 Bucket Policies enforcing TLS and SSE-KMS; S3 Server Access Logging; AWS X-Ray active tracing.

## Deployment
```bash
cd terraform
terraform init
terraform apply -var="sender_email=you@example.com" -var="security_team_email=secops@example.com" -var="demo_owner_recipient_email=owner@example.com"