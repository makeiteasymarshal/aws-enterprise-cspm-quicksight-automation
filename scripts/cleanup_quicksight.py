import argparse
import boto3
from botocore.exceptions import ClientError

REGION = "ap-south-1"
PROJECT_PREFIX = "enterprise-cspm"
DASHBOARD_ID = f"{PROJECT_PREFIX}-1500-accounts-dashboard"
DATASETS = [
    f"{PROJECT_PREFIX}-latest-findings-ds",
    f"{PROJECT_PREFIX}-account-summary-ds",
]
DATASOURCE_ID = f"{PROJECT_PREFIX}-athena-ds"

sts = boto3.client("sts", region_name=REGION)
qs = boto3.client("quicksight", region_name=REGION)


def safe_call(label: str, fn, **kwargs):
    try:
        fn(**kwargs)
        print(f"[OK] Deleted/Cleaned: {label}")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("ResourceNotFoundException", "InvalidParameterValueException"):
            print(f"[SKIP] Already absent: {label}")
        else:
            print(f"[WARN] Could not clean {label} ({code}): {exc.response['Error']['Message']}")


def main():
    parser = argparse.ArgumentParser(description="Clean up QuickSight Dashboard, Datasets, DataSource, and Subscription")
    parser.add_argument("--delete-subscription", action="store_true", help="Also close QuickSight account subscription to stop monthly fees")
    args = parser.parse_args()

    account_id = sts.get_caller_identity()["Account"]
    print(f"Cleaning up QuickSight resources in AWS Account: {account_id}")

    safe_call(f"Dashboard ({DASHBOARD_ID})", qs.delete_dashboard, AwsAccountId=account_id, DashboardId=DASHBOARD_ID)

    for ds_id in DATASETS:
        safe_call(f"SPICE Dataset ({ds_id})", qs.delete_data_set, AwsAccountId=account_id, DataSetId=ds_id)

    safe_call(f"Athena DataSource ({DATASOURCE_ID})", qs.delete_data_source, AwsAccountId=account_id, DataSourceId=DATASOURCE_ID)

    safe_call("QuickSight KMS Key Registration", qs.update_key_registration, AwsAccountId=account_id, KeyRegistration=[])

    if args.delete_subscription:
        try:
            settings = qs.describe_account_settings(AwsAccountId=account_id)["AccountSettings"]
            notif_email = settings.get("NotificationEmail", "admin@example.com")
            qs.update_account_settings(
                AwsAccountId=account_id,
                DefaultNamespace="default",
                NotificationEmail=notif_email,
                TerminationProtectionEnabled=False
            )
            qs.delete_account_subscription(AwsAccountId=account_id)
            print("[OK] Closed QuickSight Account Subscription (billing stopped).")
        except ClientError as exc:
            print(f"[WARN] QuickSight subscription close: {exc.response['Error']['Message']}")


if __name__ == "__main__":
    main()
