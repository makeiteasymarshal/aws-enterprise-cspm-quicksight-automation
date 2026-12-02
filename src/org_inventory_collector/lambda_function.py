import json
import os
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

organizations = boto3.client("organizations")
securityhub = boto3.client("securityhub")
dynamodb = boto3.resource("dynamodb")
s3 = boto3.client("s3")

ACCOUNT_METADATA_TABLE = os.environ["ACCOUNT_METADATA_TABLE"]
CSPM_LAKE_BUCKET = os.environ["CSPM_LAKE_BUCKET"]
REPORTS_BUCKET = os.environ["REPORTS_BUCKET"]
KMS_KEY_ARN = os.environ["KMS_KEY_ARN"]


def get_account_tags(account_id: str) -> dict:
    """Fetches AccountOwnerEmail, SecurityOwnerEmail, BusinessUnit tags from AWS Organizations."""
    tags_dict = {}
    paginator = organizations.get_paginator("list_tags_for_resource")
    for page in paginator.paginate(ResourceId=account_id):
        for tag in page.get("Tags", []):
            tags_dict[tag["Key"]] = tag["Value"]
    return tags_dict


def sync_organizations_accounts() -> dict:
    """Collects all active member accounts in AWS Organizations and syncs owner metadata to DynamoDB."""
    table = dynamodb.Table(ACCOUNT_METADATA_TABLE)
    synced_accounts = []

    try:
        paginator = organizations.get_paginator("list_accounts")
        with table.batch_writer() as batch:
            for page in paginator.paginate():
                for acct in page.get("Accounts", []):
                    if acct.get("Status") != "ACTIVE":
                        continue

                    account_id = acct["Id"]
                    tags = get_account_tags(account_id)

                    item = {
                        "AccountId": account_id,
                        "AccountName": acct.get("Name", account_id),
                        "BusinessUnit": tags.get("BusinessUnit", "Enterprise-Core"),
                        "Environment": tags.get("Environment", "PROD"),
                        "AccountOwnerName": tags.get("AccountOwnerName", "Cloud Account Owner"),
                        "AccountOwnerEmail": tags.get("AccountOwnerEmail", acct.get("Email", "")),
                        "SecurityOwnerName": tags.get("SecurityOwnerName", "Account Security Lead"),
                        "SecurityOwnerEmail": tags.get("SecurityOwnerEmail", acct.get("Email", "")),
                        "LastSyncedAt": datetime.now(timezone.utc).isoformat()
                    }
                    batch.put_item(Item=item)
                    synced_accounts.append(item)

        return {"status": "SYNCED_FROM_AWS_ORGANIZATIONS", "count": len(synced_accounts), "accounts": synced_accounts}

    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("AWSOrganizationsNotInUseException", "AccessDeniedException"):
            return {
                "status": "STANDALONE_ACCOUNT_MODE",
                "message": f"AWS Organizations not active ({code}). Relying on seeded 1,500 member accounts in DynamoDB.",
                "count": 0,
                "accounts": []
            }
        raise


def collect_live_security_hub_snapshot(now_utc: datetime) -> int:
    """Collects live ACTIVE/FAILED findings directly from Security Hub API and archives to KMS-encrypted S3."""
    findings = []
    paginator = securityhub.get_paginator("get_findings")
    filters = {
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "WorkflowStatus": [
            {"Value": "NEW", "Comparison": "EQUALS"},
            {"Value": "NOTIFIED", "Comparison": "EQUALS"}
        ]
    }

    for page in paginator.paginate(Filters=filters, PaginationConfig={"MaxItems": 2000}):
        findings.extend(page.get("Findings", []))

    if findings:
        s3_key = (
            f"raw-collector-snapshots/year={now_utc.strftime('%Y')}/"
            f"month={now_utc.strftime('%m')}/day={now_utc.strftime('%d')}/"
            f"securityhub-live-{now_utc.strftime('%H%M%S')}.json"
        )
        s3.put_object(
            Bucket=CSPM_LAKE_BUCKET,
            Key=s3_key,
            Body=json.dumps(findings, default=str).encode("utf-8"),
            ContentType="application/json",
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=KMS_KEY_ARN
        )

    return len(findings)


def lambda_handler(event, context):
    now_utc = datetime.now(timezone.utc)
    org_result = sync_organizations_accounts()
    live_findings_count = collect_live_security_hub_snapshot(now_utc)

    if org_result["count"] > 0:
        inv_key = f"org-inventory/org-accounts-{now_utc.strftime('%Y-%m-%d')}.json"
        s3.put_object(
            Bucket=REPORTS_BUCKET,
            Key=inv_key,
            Body=json.dumps(org_result["accounts"], default=str).encode("utf-8"),
            ContentType="application/json",
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=KMS_KEY_ARN
        )

    return {
        "timestamp": now_utc.isoformat(),
        "organization_sync": org_result["status"],
        "organization_accounts_synced": org_result["count"],
        "live_security_hub_findings_archived": live_findings_count
    }