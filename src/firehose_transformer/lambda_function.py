import base64
import json
from datetime import datetime, timezone


def flatten_finding(finding: dict) -> dict:
    """Converts nested AWS Security Hub ASFF JSON into a clean flat record for Athena/QuickSight."""
    severity = finding.get("Severity", {})
    compliance = finding.get("Compliance", {})
    workflow = finding.get("Workflow", {})
    remediation = finding.get("Remediation", {}).get("Recommendation", {})
    resources = finding.get("Resources", [{}])
    primary_resource = resources[0] if resources else {}

    return {
        "finding_id": finding.get("Id", "unknown-id"),
        "aws_account_id": finding.get("AwsAccountId", "000000000000"),
        "account_name": finding.get("AwsAccountName", f"AWS-Account-{finding.get('AwsAccountId', 'Unknown')}"),
        "region": finding.get("Region", "ap-south-1"),
        "severity_label": severity.get("Label", "MEDIUM").upper(),
        "severity_normalized": int(severity.get("Normalized", 40)),
        "compliance_status": compliance.get("Status", "FAILED").upper(),
        "workflow_status": workflow.get("Status", "NEW").upper(),
        "title": finding.get("Title", "Untitled Security Finding").replace("\n", " "),
        "description": finding.get("Description", "").replace("\n", " ")[:500],
        "resource_type": primary_resource.get("Type", "AwsResource"),
        "resource_id": primary_resource.get("Id", "unknown-resource"),
        "generator_id": finding.get("GeneratorId", "security-hub"),
        "remediation_text": remediation.get("Text", "Review AWS Security Hub console for remediation steps.").replace("\n", " "),
        "remediation_url": remediation.get("Url", "https://docs.aws.amazon.com/securityhub/"),
        "updated_at": finding.get("UpdatedAt", datetime.now(timezone.utc).isoformat()),
    }


def lambda_handler(event, context):
    output_records = []

    for record in event.get("records", []):
        record_id = record["recordId"]
        try:
            raw_payload = base64.b64decode(record["data"]).decode("utf-8")
            parsed = json.loads(raw_payload)

            findings_list = []
            if "detail" in parsed and "findings" in parsed["detail"]:
                findings_list = parsed["detail"]["findings"]
            elif "Id" in parsed and "Severity" in parsed:
                findings_list = [parsed]

            if not findings_list:
                output_records.append({
                    "recordId": record_id,
                    "result": "Dropped",
                    "data": record["data"]
                })
                continue

            ndjson_lines = []
            for f in findings_list:
                flat = flatten_finding(f)
                ndjson_lines.append(json.dumps(flat))

            joined_payload = "\n".join(ndjson_lines) + "\n"
            encoded_data = base64.b64encode(joined_payload.encode("utf-8")).decode("utf-8")

            output_records.append({
                "recordId": record_id,
                "result": "Ok",
                "data": encoded_data
            })

        except Exception as exc:
            print(f"Error transforming Firehose record {record_id}: {str(exc)}")
            output_records.append({
                "recordId": record_id,
                "result": "ProcessingFailed",
                "data": record["data"]
            })

    return {"records": output_records}