import argparse
import json
import random
import uuid
from datetime import datetime, timezone
import boto3

BUSINESS_UNITS = [
    ("Core-Banking", "arjun.menon", "priya.nair"),
    ("Payments-UPI", "karthik.rajan", "divya.sharma"),
    ("Retail-Digital", "vikram.s", "ananya.rao"),
    ("Data-Analytics", "suresh.babu", "meera.krishnan"),
    ("Shared-Services", "rohit.verma", "sneha.iyer"),
]

ENVIRONMENTS = ["PROD", "PROD", "UAT", "DEV"]
REGIONS = ["ap-south-1", "us-east-1", "eu-west-1", "ap-southeast-1"]

FINDING_TEMPLATES = [
    {
        "severity": "CRITICAL",
        "norm": 90,
        "title": "S3.2 S3 buckets should prohibit public read access",
        "res_type": "AwsS3Bucket",
        "res_prefix": "arn:aws:s3:::corp-customer-kyc-docs-",
        "remediation": "Enable S3 Block Public Access at the bucket and account level immediately."
    },
    {
        "severity": "CRITICAL",
        "norm": 95,
        "title": "IAM.6 Hardware MFA should be enabled for the root user",
        "res_type": "AwsAccount",
        "res_prefix": "arn:aws:iam::",
        "remediation": "Activate a hardware or virtual MFA device on the AWS root account."
    },
    {
        "severity": "HIGH",
        "norm": 70,
        "title": "EC2.19 Security groups should not allow unrestricted access to ports with high risk (22, 3389)",
        "res_type": "AwsEc2SecurityGroup",
        "res_prefix": "arn:aws:ec2:ap-south-1:",
        "remediation": "Restrict ingress rules on port 22/3389 from 0.0.0.0/0 to corporate VPN CIDR."
    },
    {
        "severity": "HIGH",
        "norm": 75,
        "title": "RDS.3 RDS DB instances should have encryption at rest enabled",
        "res_type": "AwsRdsDbInstance",
        "res_prefix": "arn:aws:rds:ap-south-1:",
        "remediation": "Snapshot the unencrypted RDS instance, copy with KMS encryption, and restore."
    },
    {
        "severity": "MEDIUM",
        "norm": 40,
        "title": "IAM.3 IAM users' access keys should be rotated every 90 days or less",
        "res_type": "AwsIamUser",
        "res_prefix": "arn:aws:iam::",
        "remediation": "Generate a new IAM access key, update applications, and deactivate the old key."
    },
    {
        "severity": "MEDIUM",
        "norm": 45,
        "title": "EC2.3 Attached EBS volumes should be encrypted at rest",
        "res_type": "AwsEc2Volume",
        "res_prefix": "arn:aws:ec2:ap-south-1:",
        "remediation": "Enable default EBS encryption in the region and migrate unencrypted volumes."
    },
    {
        "severity": "LOW",
        "norm": 20,
        "title": "S3.5 S3 buckets should require requests to use Secure Socket Layer (SSL)",
        "res_type": "AwsS3Bucket",
        "res_prefix": "arn:aws:s3:::corp-internal-logs-",
        "remediation": "Attach a bucket policy denying any s3:* action where aws:SecureTransport is false."
    },
    {
        "severity": "LOW",
        "norm": 25,
        "title": "EC2.8 EC2 instances should use Instance Metadata Service Version 2 (IMDSv2)",
        "res_type": "AwsEc2Instance",
        "res_prefix": "arn:aws:ec2:ap-south-1:",
        "remediation": "Modify instance metadata options to set HttpTokens=required."
    }
]


def main():
    parser = argparse.ArgumentParser(description="Seed 1,500 AWS Member Accounts & CSPM Findings into Production Pipeline")
    parser.add_argument("--region", default="ap-south-1", help="AWS Region")
    parser.add_argument("--table", default="enterprise-cspm-account-metadata", help="DynamoDB Account Metadata Table")
    parser.add_argument("--stream", default="enterprise-cspm-findings-stream", help="Kinesis Firehose Delivery Stream")
    parser.add_argument("--accounts", type=int, default=1500, help="Number of member accounts to simulate")
    args = parser.parse_args()

    dynamodb = boto3.resource("dynamodb", region_name=args.region)
    firehose = boto3.client("firehose", region_name=args.region)
    table = dynamodb.Table(args.table)

    now_iso = datetime.now(timezone.utc).isoformat()
    accounts = []

    print(f"[1/2] Generating and writing {args.accounts} AWS Member Accounts metadata into DynamoDB ({args.table})...")
    with table.batch_writer() as batch:
        for idx in range(1, args.accounts + 1):
            account_id = f"{100000000000 + idx}"
            bu, acct_owner, sec_owner = random.choice(BUSINESS_UNITS)
            env = random.choice(ENVIRONMENTS)
            account_name = f"{bu.lower()}-{env.lower()}-{idx:04d}"

            item = {
                "AccountId": account_id,
                "AccountName": account_name,
                "BusinessUnit": bu,
                "Environment": env,
                "AccountOwnerName": acct_owner.replace(".", " ").title(),
                "AccountOwnerEmail": f"{acct_owner}.{idx}@enterprise-cspm-demo.com",
                "SecurityOwnerName": sec_owner.replace(".", " ").title(),
                "SecurityOwnerEmail": f"{sec_owner}.sec@enterprise-cspm-demo.com"
            }
            accounts.append(item)
            batch.put_item(Item=item)

    print(f"      Successfully seeded {args.accounts} accounts into DynamoDB!")

    print(f"[2/2] Streaming ~4,500 ASFF Security Hub findings across 1,500 accounts into Firehose ({args.stream})...")
    records_buffer = []
    total_sent = 0

    for acc in accounts:
        num_findings = random.randint(1, 5)
        chosen_templates = random.sample(FINDING_TEMPLATES, num_findings)

        for tmpl in chosen_templates:
            region = random.choice(REGIONS)
            finding_asff = {
                "SchemaVersion": "2018-10-08",
                "Id": f"arn:aws:securityhub:{region}:{acc['AccountId']}:finding/{uuid.uuid4()}",
                "ProductArn": f"arn:aws:securityhub:{region}::product/aws/securityhub",
                "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0",
                "AwsAccountId": acc["AccountId"],
                "AwsAccountName": acc["AccountName"],
                "Region": region,
                "CreatedAt": now_iso,
                "UpdatedAt": now_iso,
                "Severity": {
                    "Label": tmpl["severity"],
                    "Normalized": tmpl["norm"]
                },
                "Title": tmpl["title"],
                "Description": f"Automated CSPM control failure detected in {acc['AccountName']} ({acc['Environment']}).",
                "Resources": [
                    {
                        "Type": tmpl["res_type"],
                        "Id": f"{tmpl['res_prefix']}{acc['AccountId']}:res-{random.randint(10000, 99999)}"
                    }
                ],
                "Compliance": {"Status": "FAILED"},
                "Workflow": {"Status": "NEW"},
                "Remediation": {
                    "Recommendation": {
                        "Text": tmpl["remediation"],
                        "Url": "https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards.html"
                    }
                }
            }

            records_buffer.append({"Data": (json.dumps(finding_asff) + "\n").encode("utf-8")})

            if len(records_buffer) == 500:
                firehose.put_record_batch(DeliveryStreamName=args.stream, Records=records_buffer)
                total_sent += len(records_buffer)
                records_buffer.clear()

    if records_buffer:
        firehose.put_record_batch(DeliveryStreamName=args.stream, Records=records_buffer)
        total_sent += len(records_buffer)

    print(f"      Successfully streamed {total_sent} findings into Firehose!")
    print("Done! Wait ~65 seconds for Firehose buffer to flush into S3, then query Athena / QuickSight or trigger Step Functions.")


if __name__ == "__main__":
    main()