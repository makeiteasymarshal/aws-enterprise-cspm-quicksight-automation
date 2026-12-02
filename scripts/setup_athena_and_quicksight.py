import argparse
import json
import os
import time
import boto3
from botocore.exceptions import ClientError

REGION = "ap-south-1"
DATABASE = "enterprise_cspm_db"
WORKGROUP = "enterprise-cspm-workgroup"
PROJECT_PREFIX = "enterprise-cspm"
DASHBOARD_ID = f"{PROJECT_PREFIX}-1500-accounts-dashboard"

sts = boto3.client("sts", region_name=REGION)
iam = boto3.client("iam", region_name=REGION)
kms = boto3.client("kms", region_name=REGION)
athena = boto3.client("athena", region_name=REGION)
qs = boto3.client("quicksight", region_name=REGION)


def get_account_and_kms():
    account_id = sts.get_caller_identity()["Account"]
    alias_resp = kms.describe_key(KeyId=f"alias/{PROJECT_PREFIX}-cmk")
    kms_arn = alias_resp["KeyMetadata"]["Arn"]
    return account_id, kms_arn


def create_athena_views():
    """Executes all SQL views from quicksight/athena_cspm_views.sql automatically."""
    sql_path = os.path.join(os.path.dirname(__file__), "..", "quicksight", "athena_cspm_views.sql")
    with open(sql_path, "r", encoding="utf-8") as fh:
        raw_sql = fh.read()

    queries = [q.strip() for q in raw_sql.split(";") if q.strip()]
    for idx, query in enumerate(queries, start=1):
        resp = athena.start_query_execution(
            QueryString=query,
            QueryExecutionContext={"Database": DATABASE},
            WorkGroup=WORKGROUP
        )
        qid = resp["QueryExecutionId"]

        while True:
            state_resp = athena.get_query_execution(QueryExecutionId=qid)
            state = state_resp["QueryExecution"]["Status"]["State"]
            if state == "SUCCEEDED":
                print(f"[OK] Athena SQL View {idx}/{len(queries)} created ({qid})")
                break
            if state in ("FAILED", "CANCELLED"):
                reason = state_resp["QueryExecution"]["Status"].get("StateChangeReason", "Unknown")
                raise RuntimeError(f"Athena view query {idx} {state}: {reason}")
            time.sleep(2)


def ensure_quicksight_subscription(account_id: str, notification_email: str | None):
    """Waits for any previous subscription deletion to complete, then activates and polls until ACCOUNT_CREATED."""
    for _ in range(30):
        try:
            sub = qs.describe_account_subscription(AwsAccountId=account_id)["AccountInfo"]
            status = sub.get("AccountSubscriptionStatus", "")
            if status == "ACCOUNT_CREATED":
                print(f"[OK] QuickSight Account Subscription is ACTIVE ({sub.get('AccountName')}).")
                return
            if status in ("DELETING", "UNSUBSCRIBED"):
                print(f"[WAIT] Previous QuickSight subscription is in {status} state. Waiting 5s...")
                time.sleep(5)
                continue
            print(f"[WAIT] QuickSight subscription status: {status}. Waiting 5s...")
            time.sleep(5)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise

    if not notification_email:
        raise RuntimeError(
            "QuickSight subscription is not active. Re-run with --notification-email <your-email>."
        )

    print(f"[INFO] Creating QuickSight Enterprise subscription for account {account_id}...")
    try:
        qs.create_account_subscription(
            Edition="ENTERPRISE",
            AuthenticationMethod="IAM_AND_QUICKSIGHT",
            AwsAccountId=account_id,
            AccountName=f"{PROJECT_PREFIX}-{account_id}",
            NotificationEmail=notification_email
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceExistsException", "ConflictException"):
            raise

    for _ in range(40):
        try:
            sub = qs.describe_account_subscription(AwsAccountId=account_id)["AccountInfo"]
            status = sub.get("AccountSubscriptionStatus", "")
            if status == "ACCOUNT_CREATED":
                users = qs.list_users(AwsAccountId=account_id, Namespace="default").get("UserList", [])
                if users:
                    print("[OK] QuickSight Enterprise subscription is now ACTIVE and admin user is ready.")
                    return
            print(f"[WAIT] Provisioning QuickSight subscription ({status})... Waiting 5s")
        except ClientError:
            pass
        time.sleep(5)

    raise RuntimeError("Timed out waiting for QuickSight account subscription to reach ACCOUNT_CREATED.")


def ensure_quicksight_service_roles_and_policies(account_id: str, kms_arn: str):
    """Creates QuickSight IAM service roles and attaches Athena, S3, Glue, and KMS policies."""
    lake_bucket = f"{PROJECT_PREFIX}-data-lake-{account_id}"
    reports_bucket = f"{PROJECT_PREFIX}-reports-{account_id}"

    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "quicksight.amazonaws.com"},
            "Action": "sts:AssumeRole"
        }]
    }

    inline_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:ListAllMyBuckets",
                    "s3:GetBucketLocation"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetObject",
                    "s3:ListBucket",
                    "s3:GetBucketLocation",
                    "s3:PutObject",
                    "s3:AbortMultipartUpload",
                    "s3:ListBucketMultipartUploads"
                ],
                "Resource": [
                    f"arn:aws:s3:::{lake_bucket}",
                    f"arn:aws:s3:::{lake_bucket}/*",
                    f"arn:aws:s3:::{reports_bucket}",
                    f"arn:aws:s3:::{reports_bucket}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "kms:Decrypt",
                    "kms:Encrypt",
                    "kms:GenerateDataKey*",
                    "kms:DescribeKey"
                ],
                "Resource": [kms_arn]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "athena:BatchGetQueryExecution",
                    "athena:GetQueryExecution",
                    "athena:GetQueryResults",
                    "athena:GetQueryResultsStream",
                    "athena:ListQueryExecutions",
                    "athena:StartQueryExecution",
                    "athena:StopQueryExecution",
                    "athena:GetWorkGroup",
                    "athena:GetDataCatalog"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "glue:GetDatabase",
                    "glue:GetDatabases",
                    "glue:GetTable",
                    "glue:GetTables",
                    "glue:GetPartition",
                    "glue:GetPartitions"
                ],
                "Resource": "*"
            }
        ]
    }

    required_roles = [
        "aws-quicksight-service-role-v0",
        "aws-quicksight-s3-consumers-role-v0"
    ]

    created_any = False
    for role_name in required_roles:
        try:
            iam.get_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                iam.create_role(
                    Path="/service-role/",
                    RoleName=role_name,
                    AssumeRolePolicyDocument=json.dumps(trust_policy),
                    Description=f"QuickSight service role ({role_name})"
                )
                print(f"[OK] Created IAM service role: /service-role/{role_name}")
                created_any = True
            else:
                raise

        try:
            iam.attach_role_policy(
                RoleName=role_name,
                PolicyArn="arn:aws:iam::aws:policy/service-role/AWSQuickSightAthenaAccess"
            )
        except ClientError:
            pass

        iam.put_role_policy(
            RoleName=role_name,
            PolicyName="EnterpriseCSPMQuickSightAccess",
            PolicyDocument=json.dumps(inline_policy)
        )
        print(f"[OK] Attached AWSQuickSightAthenaAccess + S3/KMS inline policy to: {role_name}")

    if created_any:
        print("[INFO] Waiting 15 seconds for IAM role propagation...")
        time.sleep(15)

    try:
        qs.update_key_registration(
            AwsAccountId=account_id,
            KeyRegistration=[{"KeyArn": kms_arn, "DefaultKey": True}]
        )
        print(f"[OK] Registered KMS CMK in QuickSight: {kms_arn}")
    except ClientError as exc:
        print(f"[INFO] QuickSight KMS key registration: {exc.response['Error']['Code']}")


def get_all_quicksight_users(account_id: str) -> list:
    resp = qs.list_users(AwsAccountId=account_id, Namespace="default")
    users = resp.get("UserList", [])
    if not users:
        raise RuntimeError("No QuickSight users found in default namespace.")
    print(f"[OK] Found {len(users)} QuickSight user(s):")
    for u in users:
        print(f"     - {u.get('UserName')} ({u.get('Role')})")
    return users


def build_permissions(users: list, resource_type: str) -> list:
    grants = []
    for u in users:
        arn = u["Arn"]
        if resource_type == "DATASOURCE":
            actions = [
                "quicksight:DescribeDataSource",
                "quicksight:DescribeDataSourcePermissions",
                "quicksight:PassDataSource",
                "quicksight:UpdateDataSource",
                "quicksight:DeleteDataSource",
                "quicksight:UpdateDataSourcePermissions"
            ]
        elif resource_type == "DATASET":
            actions = [
                "quicksight:DescribeDataSet",
                "quicksight:DescribeDataSetPermissions",
                "quicksight:PassDataSet",
                "quicksight:DescribeIngestion",
                "quicksight:ListIngestions",
                "quicksight:UpdateDataSet",
                "quicksight:DeleteDataSet",
                "quicksight:CreateIngestion",
                "quicksight:CancelIngestion",
                "quicksight:UpdateDataSetPermissions"
            ]
        else:
            actions = [
                "quicksight:DescribeDashboard",
                "quicksight:ListDashboardVersions",
                "quicksight:UpdateDashboardPermissions",
                "quicksight:QueryDashboard",
                "quicksight:UpdateDashboard",
                "quicksight:DeleteDashboard",
                "quicksight:DescribeDashboardPermissions",
                "quicksight:UpdateDashboardPublishedVersion"
            ]
        grants.append({"Principal": arn, "Actions": actions})
    return grants


def create_or_recreate_datasource(account_id: str, users: list) -> str:
    ds_id = f"{PROJECT_PREFIX}-athena-ds"
    perms = build_permissions(users, "DATASOURCE")

    while True:
        try:
            existing = qs.describe_data_source(AwsAccountId=account_id, DataSourceId=ds_id)["DataSource"]
            status = existing.get("Status", "")
            if "FAILED" in status:
                qs.delete_data_source(AwsAccountId=account_id, DataSourceId=ds_id)
                time.sleep(5)
            elif status == "CREATION_SUCCESSFUL":
                qs.update_data_source_permissions(
                    AwsAccountId=account_id,
                    DataSourceId=ds_id,
                    GrantPermissions=perms
                )
                print(f"[OK] Using healthy QuickSight Athena Data Source: {ds_id}")
                return existing["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

        resp = qs.create_data_source(
            AwsAccountId=account_id,
            DataSourceId=ds_id,
            Name="Enterprise-CSPM-Athena-Source",
            Type="ATHENA",
            DataSourceParameters={"AthenaParameters": {"WorkGroup": WORKGROUP}},
            Permissions=perms
        )
        ds_arn = resp["Arn"]

        for _ in range(15):
            ds_info = qs.describe_data_source(AwsAccountId=account_id, DataSourceId=ds_id)["DataSource"]
            status = ds_info.get("Status")
            if status == "CREATION_SUCCESSFUL":
                print(f"[OK] Created & Verified QuickSight Athena Data Source: {ds_id}")
                return ds_arn
            if status == "CREATION_FAILED":
                err_info = ds_info.get("ErrorInfo", {})
                print(f"\n[ACTION REQUIRED] QuickSight service role binding needs one-time activation in QuickSight:")
                print(f"1. Open: https://{REGION}.quicksight.aws.amazon.com/sn/admin#security")
                print(f"2. Under 'QuickSight access to AWS services' -> Manage -> Check 'Amazon Athena' & 'Amazon S3'")
                print(f"3. Select buckets: enterprise-cspm-data-lake-{account_id} & enterprise-cspm-reports-{account_id} -> Save")
                input("Press ENTER here after clicking Save in QuickSight to automatically continue...")
                break
            time.sleep(2)


def create_or_refresh_spice_dataset(account_id: str, users: list, ds_arn: str, dataset_id: str, name: str, table_name: str, columns: list) -> str:
    perms = build_permissions(users, "DATASET")
    physical_map = {
        "MainTable": {
            "RelationalTable": {
                "DataSourceArn": ds_arn,
                "Catalog": "AwsDataCatalog",
                "Schema": DATABASE,
                "Name": table_name,
                "InputColumns": columns
            }
        }
    }

    try:
        resp = qs.create_data_set(
            AwsAccountId=account_id,
            DataSetId=dataset_id,
            Name=name,
            PhysicalTableMap=physical_map,
            ImportMode="SPICE",
            Permissions=perms
        )
        ds_out_arn = resp["Arn"]
        print(f"[OK] Created SPICE Dataset: {name} ({dataset_id})")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceExistsException":
            qs.update_data_set(
                AwsAccountId=account_id,
                DataSetId=dataset_id,
                Name=name,
                PhysicalTableMap=physical_map,
                ImportMode="SPICE"
            )
            qs.update_data_set_permissions(
                AwsAccountId=account_id,
                DataSetId=dataset_id,
                GrantPermissions=perms
            )
            resp = qs.describe_data_set(AwsAccountId=account_id, DataSetId=dataset_id)
            ds_out_arn = resp["DataSet"]["Arn"]
            qs.create_ingestion(
                AwsAccountId=account_id,
                DataSetId=dataset_id,
                IngestionId=f"ingest-{int(time.time())}"
            )
            print(f"[OK] Updated & triggered SPICE refresh for dataset: {name}")
        else:
            raise

    for _ in range(30):
        ing = qs.list_ingestions(AwsAccountId=account_id, DataSetId=dataset_id, MaxResults=1)["Ingestions"][0]
        status = ing["IngestionStatus"]
        if status == "COMPLETED":
            rows = ing.get("RowInfo", {}).get("RowsIngested", "unknown")
            print(f"     -> SPICE Ingestion COMPLETED ({rows} rows ingested)")
            return ds_out_arn
        if status in ("FAILED", "CANCELLED"):
            raise RuntimeError(f"SPICE Ingestion {status}: {ing.get('ErrorInfo', {})}")
        time.sleep(3)

    return ds_out_arn


def create_and_verify_dashboard(account_id: str, users: list, findings_ds_arn: str, summary_ds_arn: str):
    dashboard_name = "Enterprise CSPM Dashboard (1,500 AWS Accounts)"
    perms = build_permissions(users, "DASHBOARD")

    definition = {
        "DataSetIdentifierDeclarations": [
            {"Identifier": "FindingsDS", "DataSetArn": findings_ds_arn},
            {"Identifier": "AccountSummaryDS", "DataSetArn": summary_ds_arn}
        ],
        "Sheets": [
            {
                "SheetId": "cspm-overview-sheet",
                "Name": "1,500 Accounts CSPM Posture",
                "Layouts": [
                    {
                        "Configuration": {
                            "GridLayout": {
                                "Elements": [
                                    {"ElementId": "kpi-total-findings", "ElementType": "VISUAL", "ColumnIndex": 0, "ColumnSpan": 18, "RowIndex": 0, "RowSpan": 8},
                                    {"ElementId": "donut-severity-split", "ElementType": "VISUAL", "ColumnIndex": 18, "ColumnSpan": 18, "RowIndex": 0, "RowSpan": 8},
                                    {"ElementId": "bar-top-accounts", "ElementType": "VISUAL", "ColumnIndex": 0, "ColumnSpan": 36, "RowIndex": 8, "RowSpan": 10},
                                    {"ElementId": "table-account-posture", "ElementType": "VISUAL", "ColumnIndex": 0, "ColumnSpan": 36, "RowIndex": 18, "RowSpan": 12}
                                ]
                            }
                        }
                    }
                ],
                "Visuals": [
                    {
                        "KPIVisual": {
                            "VisualId": "kpi-total-findings",
                            "Title": {"Visibility": "VISIBLE", "FormatText": {"PlainText": "Total Active CSPM Findings"}},
                            "ChartConfiguration": {
                                "FieldWells": {
                                    "Values": [
                                        {
                                            "CategoricalMeasureField": {
                                                "FieldId": "kpi-val-1",
                                                "Column": {"DataSetIdentifier": "FindingsDS", "ColumnName": "finding_id"},
                                                "AggregationFunction": "COUNT"
                                            }
                                        }
                                    ]
                                }
                            }
                        }
                    },
                    {
                        "PieChartVisual": {
                            "VisualId": "donut-severity-split",
                            "Title": {"Visibility": "VISIBLE", "FormatText": {"PlainText": "Findings by Severity (CRITICAL / HIGH / MEDIUM / LOW)"}},
                            "ChartConfiguration": {
                                "FieldWells": {
                                    "PieChartAggregatedFieldWells": {
                                        "Category": [
                                            {
                                                "CategoricalDimensionField": {
                                                    "FieldId": "pie-cat-1",
                                                    "Column": {"DataSetIdentifier": "FindingsDS", "ColumnName": "severity_label"}
                                                }
                                            }
                                        ],
                                        "Values": [
                                            {
                                                "CategoricalMeasureField": {
                                                    "FieldId": "pie-val-1",
                                                    "Column": {"DataSetIdentifier": "FindingsDS", "ColumnName": "finding_id"},
                                                    "AggregationFunction": "COUNT"
                                                }
                                            }
                                        ]
                                    }
                                },
                                "DonutOptions": {"ArcOptions": {"ArcThickness": "MEDIUM"}}
                            }
                        }
                    },
                    {
                        "BarChartVisual": {
                            "VisualId": "bar-top-accounts",
                            "Title": {"Visibility": "VISIBLE", "FormatText": {"PlainText": "Vulnerable AWS Accounts Breakdown"}},
                            "ChartConfiguration": {
                                "Orientation": "HORIZONTAL",
                                "FieldWells": {
                                    "BarChartAggregatedFieldWells": {
                                        "Category": [
                                            {
                                                "CategoricalDimensionField": {
                                                    "FieldId": "bar-cat-1",
                                                    "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "account_name"}
                                                }
                                            }
                                        ],
                                        "Values": [
                                            {
                                                "NumericalMeasureField": {
                                                    "FieldId": "bar-val-1",
                                                    "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "total_findings"},
                                                    "AggregationFunction": {"SimpleNumericalAggregation": "SUM"}
                                                }
                                            }
                                        ]
                                    }
                                }
                            }
                        }
                    },
                    {
                        "TableVisual": {
                            "VisualId": "table-account-posture",
                            "Title": {"Visibility": "VISIBLE", "FormatText": {"PlainText": "1,500 Accounts Security Posture Matrix"}},
                            "ChartConfiguration": {
                                "FieldWells": {
                                    "TableUnaggregatedFieldWells": {
                                        "Values": [
                                            {"FieldId": "col-1", "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "aws_account_id"}},
                                            {"FieldId": "col-2", "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "account_name"}},
                                            {"FieldId": "col-3", "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "critical_count"}},
                                            {"FieldId": "col-4", "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "high_count"}},
                                            {"FieldId": "col-5", "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "medium_count"}},
                                            {"FieldId": "col-6", "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "low_count"}},
                                            {"FieldId": "col-7", "Column": {"DataSetIdentifier": "AccountSummaryDS", "ColumnName": "estimated_security_score"}}
                                        ]
                                    }
                                }
                            }
                        }
                    }
                ]
            }
        ]
    }

    try:
        qs.create_dashboard(
            AwsAccountId=account_id,
            DashboardId=DASHBOARD_ID,
            Name=dashboard_name,
            Definition=definition,
            Permissions=perms
        )
        print(f"[OK] Submitted QuickSight Dashboard creation: {dashboard_name}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceExistsException":
            upd = qs.update_dashboard(
                AwsAccountId=account_id,
                DashboardId=DASHBOARD_ID,
                Name=dashboard_name,
                Definition=definition
            )
            version_num = int(upd["VersionArn"].split("/")[-1])
            time.sleep(3)
            qs.update_dashboard_published_version(
                AwsAccountId=account_id,
                DashboardId=DASHBOARD_ID,
                VersionNumber=version_num
            )
            qs.update_dashboard_permissions(
                AwsAccountId=account_id,
                DashboardId=DASHBOARD_ID,
                GrantPermissions=perms
            )
            print(f"[OK] Updated & published QuickSight Dashboard v{version_num}: {dashboard_name}")
        else:
            raise

    for _ in range(15):
        dash = qs.describe_dashboard(AwsAccountId=account_id, DashboardId=DASHBOARD_ID)["Dashboard"]
        version_info = dash.get("Version", {})
        status = version_info.get("Status")
        if status == "CREATION_SUCCESSFUL":
            print(f"[SUCCESS] Dashboard Verified: {status}")
            print(f"Open URL: https://{REGION}.quicksight.aws.amazon.com/sn/dashboards/{DASHBOARD_ID}")
            return
        if status == "CREATION_FAILED":
            raise RuntimeError(f"Dashboard creation failed: {version_info.get('Errors')}")
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description="Create Athena Views & Publish QuickSight CSPM Dashboard")
    parser.add_argument("--notification-email", default=None, help="Email address for initial QuickSight activation if needed")
    args = parser.parse_args()

    account_id, kms_arn = get_account_and_kms()
    print(f"Account ID: {account_id} | KMS CMK: {kms_arn}")

    create_athena_views()
    ensure_quicksight_subscription(account_id, args.notification_email)
    ensure_quicksight_service_roles_and_policies(account_id, kms_arn)
    users = get_all_quicksight_users(account_id)
    ds_arn = create_or_recreate_datasource(account_id, users)

    findings_cols = [
        {"Name": "finding_id", "Type": "STRING"},
        {"Name": "aws_account_id", "Type": "STRING"},
        {"Name": "account_name", "Type": "STRING"},
        {"Name": "region", "Type": "STRING"},
        {"Name": "severity_label", "Type": "STRING"},
        {"Name": "severity_normalized", "Type": "INTEGER"},
        {"Name": "compliance_status", "Type": "STRING"},
        {"Name": "title", "Type": "STRING"},
        {"Name": "resource_type", "Type": "STRING"},
        {"Name": "resource_id", "Type": "STRING"},
        {"Name": "generator_id", "Type": "STRING"},
        {"Name": "remediation_text", "Type": "STRING"},
        {"Name": "updated_at", "Type": "STRING"}
    ]

    summary_cols = [
        {"Name": "aws_account_id", "Type": "STRING"},
        {"Name": "account_name", "Type": "STRING"},
        {"Name": "total_findings", "Type": "INTEGER"},
        {"Name": "critical_count", "Type": "INTEGER"},
        {"Name": "high_count", "Type": "INTEGER"},
        {"Name": "medium_count", "Type": "INTEGER"},
        {"Name": "low_count", "Type": "INTEGER"},
        {"Name": "estimated_security_score", "Type": "DECIMAL"}
    ]

    findings_ds_arn = create_or_refresh_spice_dataset(
        account_id, users, ds_arn,
        f"{PROJECT_PREFIX}-latest-findings-ds",
        "CSPM-Latest-Findings-1500-Accounts",
        "vw_cspm_latest_findings",
        findings_cols
    )

    summary_ds_arn = create_or_refresh_spice_dataset(
        account_id, users, ds_arn,
        f"{PROJECT_PREFIX}-account-summary-ds",
        "CSPM-Account-Severity-Summary",
        "vw_cspm_account_severity_summary",
        summary_cols
    )

    create_and_verify_dashboard(account_id, users, findings_ds_arn, summary_ds_arn)


if __name__ == "__main__":
    main()
