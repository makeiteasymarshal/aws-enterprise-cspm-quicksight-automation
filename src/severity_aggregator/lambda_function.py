import csv
import io
import json
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
import boto3

athena = boto3.client("athena")
s3 = boto3.client("s3")

ATHENA_DATABASE = os.environ["ATHENA_DATABASE"]
ATHENA_TABLE = os.environ["ATHENA_TABLE"]
ATHENA_WORKGROUP = os.environ["ATHENA_WORKGROUP"]
REPORTS_BUCKET = os.environ["REPORTS_BUCKET"]
KMS_KEY_ARN = os.environ["KMS_KEY_ARN"]


def run_athena_query(query: str) -> list[dict]:
    response = athena.start_query_execution(
        QueryString=query,
        QueryExecutionContext={"Database": ATHENA_DATABASE},
        WorkGroup=ATHENA_WORKGROUP,
    )
    query_execution_id = response["QueryExecutionId"]

    while True:
        status_resp = athena.get_query_execution(QueryExecutionId=query_execution_id)
        state = status_resp["QueryExecution"]["Status"]["State"]
        if state == "SUCCEEDED":
            break
        if state in ("FAILED", "CANCELLED"):
            reason = status_resp["QueryExecution"]["Status"].get("StateChangeReason", "Unknown")
            raise RuntimeError(f"Athena query {state}: {reason}")
        time.sleep(1.5)

    rows = []
    headers = []
    paginator = athena.get_paginator("get_query_results")

    for page_idx, page in enumerate(paginator.paginate(QueryExecutionId=query_execution_id)):
        result_rows = page["ResultSet"]["Rows"]
        if page_idx == 0:
            headers = [col.get("VarCharValue", "") for col in result_rows[0]["Data"]]
            data_rows = result_rows[1:]
        else:
            data_rows = result_rows

        for row in data_rows:
            values = [col.get("VarCharValue", "") for col in row["Data"]]
            rows.append(dict(zip(headers, values)))

    return rows


def lambda_handler(event, context):
    now_utc = datetime.now(timezone.utc)
    date_str = now_utc.strftime("%Y-%m-%d")
    timestamp_str = now_utc.strftime("%Y%m%d-%H%M%S")

    sql = f"""
    WITH ranked_findings AS (
        SELECT
            finding_id,
            aws_account_id,
            account_name,
            region,
            UPPER(severity_label) AS severity_label,
            severity_normalized,
            compliance_status,
            workflow_status,
            title,
            resource_type,
            resource_id,
            remediation_text,
            remediation_url,
            updated_at,
            ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY updated_at DESC) AS rn
        FROM "{ATHENA_DATABASE}"."{ATHENA_TABLE}"
        WHERE workflow_status IN ('NEW', 'NOTIFIED')
          AND compliance_status = 'FAILED'
    )
    SELECT
        finding_id,
        aws_account_id,
        account_name,
        region,
        severity_label,
        severity_normalized,
        title,
        resource_type,
        resource_id,
        remediation_text,
        remediation_url,
        updated_at
    FROM ranked_findings
    WHERE rn = 1
    ORDER BY severity_normalized DESC, aws_account_id ASC
    """

    findings = run_athena_query(sql)
    total_findings = len(findings)

    if total_findings == 0:
        return {
            "total_findings": 0,
            "message": "No active failed findings found in Athena."
        }

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    accounts_map = defaultdict(lambda: {
        "account_name": "",
        "counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        "findings": []
    })
    control_counts = defaultdict(int)

    for item in findings:
        sev = item.get("severity_label", "MEDIUM").upper()
        if sev not in severity_counts:
            sev = "MEDIUM"
        severity_counts[sev] += 1

        acct_id = item["aws_account_id"]
        accounts_map[acct_id]["account_name"] = item.get("account_name", acct_id)
        accounts_map[acct_id]["counts"][sev] += 1
        accounts_map[acct_id]["findings"].append(item)

        control_counts[item["title"]] += 1

    top_accounts = sorted(
        [
            {
                "account_id": acct_id,
                "account_name": data["account_name"],
                "critical": data["counts"]["CRITICAL"],
                "high": data["counts"]["HIGH"],
                "critical_high": data["counts"]["CRITICAL"] + data["counts"]["HIGH"],
                "medium": data["counts"]["MEDIUM"],
                "low": data["counts"]["LOW"],
                "total": sum(data["counts"].values())
            }
            for acct_id, data in accounts_map.items()
        ],
        key=lambda x: (x["critical"], x["high"], x["medium"], x["total"]),
        reverse=True
    )[:15]

    top_controls = [
        {"title": title, "count": count}
        for title, count in sorted(control_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    ]

    csv_buffer = io.StringIO()
    csv_writer = csv.DictWriter(
        csv_buffer,
        fieldnames=[
            "aws_account_id", "account_name", "severity_label", "region",
            "title", "resource_type", "resource_id", "remediation_text", "updated_at"
        ]
    )
    csv_writer.writeheader()
    for f in findings:
        csv_writer.writerow({k: f.get(k, "") for k in csv_writer.fieldnames})

    csv_key = f"executive-reports/cspm-findings-{date_str}-{timestamp_str}.csv"
    s3.put_object(
        Bucket=REPORTS_BUCKET,
        Key=csv_key,
        Body=csv_buffer.getvalue().encode("utf-8"),
        ContentType="text/csv",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=KMS_KEY_ARN
    )

    csv_presigned_url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": REPORTS_BUCKET, "Key": csv_key},
        ExpiresIn=604800
    )

    payload_key = f"workflow-payloads/payload-{date_str}-{timestamp_str}.json"
    full_payload = {
        "generated_at": now_utc.isoformat(),
        "date_str": date_str,
        "accounts": dict(accounts_map)
    }
    s3.put_object(
        Bucket=REPORTS_BUCKET,
        Key=payload_key,
        Body=json.dumps(full_payload).encode("utf-8"),
        ContentType="application/json",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=KMS_KEY_ARN
    )

    summary = {
        "date": date_str,
        "total_affected_accounts": len(accounts_map),
        "total_findings": total_findings,
        "severity_counts": severity_counts,
        "top_accounts": top_accounts,
        "top_controls": top_controls
    }

    return {
        "total_findings": total_findings,
        "payload_key": payload_key,
        "csv_url": csv_presigned_url,
        "summary": summary
    }