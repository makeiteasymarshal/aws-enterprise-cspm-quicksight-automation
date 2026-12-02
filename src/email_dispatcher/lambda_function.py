import html
import json
import os
import time
import boto3

s3 = boto3.client("s3")
ses = boto3.client("ses")
dynamodb = boto3.resource("dynamodb")

REPORTS_BUCKET = os.environ["REPORTS_BUCKET"]
ACCOUNT_METADATA_TABLE = os.environ["ACCOUNT_METADATA_TABLE"]
ALERT_HISTORY_TABLE = os.environ["ALERT_HISTORY_TABLE"]
SENDER_EMAIL = os.environ["SENDER_EMAIL"]
SECURITY_TEAM_EMAIL = os.environ["SECURITY_TEAM_EMAIL"]
DEMO_OWNER_RECIPIENT_EMAIL = os.environ["DEMO_OWNER_RECIPIENT_EMAIL"]
MAX_CRITICAL_TEST_EMAILS = int(os.environ.get("MAX_CRITICAL_TEST_EMAILS", "5"))
QUICKSIGHT_DASHBOARD_URL = os.environ["QUICKSIGHT_DASHBOARD_URL"]


def load_all_account_metadata() -> dict:
    table = dynamodb.Table(ACCOUNT_METADATA_TABLE)
    metadata = {}
    scan_kwargs = {}

    while True:
        resp = table.scan(**scan_kwargs)
        for item in resp.get("Items", []):
            metadata[item["AccountId"]] = item
        if "LastEvaluatedKey" not in resp:
            break
        scan_kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    return metadata


def build_security_team_html(summary: dict, csv_url: str) -> str:
    sev = summary["severity_counts"]
    crit_high = sev.get("CRITICAL", 0) + sev.get("HIGH", 0)
    med = sev.get("MEDIUM", 0)
    low = sev.get("LOW", 0)

    top_accounts_rows = ""
    for acc in summary.get("top_accounts", []):
        top_accounts_rows += f"""
        <tr>
          <td style="padding:8px;border:1px solid #ddd;font-family:monospace;">{html.escape(acc['account_id'])}</td>
          <td style="padding:8px;border:1px solid #ddd;">{html.escape(acc['account_name'])}</td>
          <td style="padding:8px;border:1px solid #ddd;color:#b91c1c;font-weight:bold;text-align:center;">{acc['critical_high']}</td>
          <td style="padding:8px;border:1px solid #ddd;color:#d97706;font-weight:bold;text-align:center;">{acc['medium']}</td>
          <td style="padding:8px;border:1px solid #ddd;color:#2563eb;text-align:center;">{acc['low']}</td>
          <td style="padding:8px;border:1px solid #ddd;font-weight:bold;text-align:center;">{acc['total']}</td>
        </tr>
        """

    top_controls_rows = ""
    for ctrl in summary.get("top_controls", []):
        top_controls_rows += f"""
        <tr>
          <td style="padding:8px;border:1px solid #ddd;">{html.escape(ctrl['title'])}</td>
          <td style="padding:8px;border:1px solid #ddd;font-weight:bold;text-align:center;">{ctrl['count']}</td>
        </tr>
        """

    return f"""
    <html>
    <body style="font-family:Arial,sans-serif;color:#1f2937;line-height:1.5;">
      <div style="max-width:820px;margin:0 auto;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;">
        <div style="background:#0f172a;color:#ffffff;padding:20px 24px;">
          <h2 style="margin:0;">Enterprise CSPM Daily Security Posture Digest (1,500 AWS Accounts)</h2>
          <p style="margin:6px 0 0;color:#94a3b8;">Report Date: {html.escape(summary['date'])} | Stage 1: Central Security Operations Triage</p>
        </div>

        <div style="padding:24px;">
          <p>Hello <strong>Central Security Team</strong>,</p>
          <p>Here is the consolidated CSPM posture across <strong>{summary['total_affected_accounts']} affected AWS accounts</strong> (out of 1,500 monitored accounts). Stage 2 owner alerts are being routed automatically.</p>

          <table style="width:100%;border-collapse:collapse;margin:20px 0;text-align:center;">
            <tr>
              <td style="background:#fef2f2;border:1px solid #fecaca;padding:14px;border-radius:6px;">
                <div style="font-size:12px;color:#991b1b;font-weight:bold;">CRITICAL / HIGH</div>
                <div style="font-size:26px;color:#b91c1c;font-weight:bold;">{crit_high}</div>
              </td>
              <td style="width:12px;"></td>
              <td style="background:#fffbeb;border:1px solid #fde68a;padding:14px;border-radius:6px;">
                <div style="font-size:12px;color:#92400e;font-weight:bold;">MEDIUM</div>
                <div style="font-size:26px;color:#d97706;font-weight:bold;">{med}</div>
              </td>
              <td style="width:12px;"></td>
              <td style="background:#eff6ff;border:1px solid #bfdbfe;padding:14px;border-radius:6px;">
                <div style="font-size:12px;color:#1e40af;font-weight:bold;">LOW</div>
                <div style="font-size:26px;color:#2563eb;font-weight:bold;">{low}</div>
              </td>
              <td style="width:12px;"></td>
              <td style="background:#f3f4f6;border:1px solid #d1d5db;padding:14px;border-radius:6px;">
                <div style="font-size:12px;color:#374151;font-weight:bold;">TOTAL ACTIVE</div>
                <div style="font-size:26px;color:#111827;font-weight:bold;">{summary['total_findings']}</div>
              </td>
            </tr>
          </table>

          <div style="margin:24px 0;">
            <a href="{html.escape(QUICKSIGHT_DASHBOARD_URL)}" style="background:#2563eb;color:#ffffff;padding:12px 20px;text-decoration:none;border-radius:6px;font-weight:bold;display:inline-block;margin-right:10px;">Open QuickSight CSPM Dashboard</a>
            <a href="{html.escape(csv_url)}" style="background:#059669;color:#ffffff;padding:12px 20px;text-decoration:none;border-radius:6px;font-weight:bold;display:inline-block;">Download Full CSV Report (7-Day Link)</a>
          </div>

          <h3 style="border-bottom:2px solid #e5e7eb;padding-bottom:6px;">Top 15 High-Risk AWS Accounts</h3>
          <table style="width:100%;border-collapse:collapse;font-size:13px;margin-bottom:24px;">
            <thead>
              <tr style="background:#f8fafc;">
                <th style="padding:8px;border:1px solid #ddd;text-align:left;">Account ID</th>
                <th style="padding:8px;border:1px solid #ddd;text-align:left;">Account Name</th>
                <th style="padding:8px;border:1px solid #ddd;">Crit/High</th>
                <th style="padding:8px;border:1px solid #ddd;">Medium</th>
                <th style="padding:8px;border:1px solid #ddd;">Low</th>
                <th style="padding:8px;border:1px solid #ddd;">Total</th>
              </tr>
            </thead>
            <tbody>{top_accounts_rows}</tbody>
          </table>

          <h3 style="border-bottom:2px solid #e5e7eb;padding-bottom:6px;">Top 10 Violated Security Controls</h3>
          <table style="width:100%;border-collapse:collapse;font-size:13px;">
            <thead>
              <tr style="background:#f8fafc;">
                <th style="padding:8px;border:1px solid #ddd;text-align:left;">Control / Finding Title</th>
                <th style="padding:8px;border:1px solid #ddd;">Affected Resources</th>
              </tr>
            </thead>
            <tbody>{top_controls_rows}</tbody>
          </table>
        </div>
      </div>
    </body>
    </html>
    """


def build_account_owner_html(account_id: str, meta: dict, account_data: dict, date_str: str) -> str:
    counts = account_data["counts"]
    crit = counts.get("CRITICAL", 0)
    high = counts.get("HIGH", 0)
    med = counts.get("MEDIUM", 0)
    low = counts.get("LOW", 0)

    findings_rows = ""
    for f in account_data["findings"][:50]:
        sev = f.get("severity_label", "MEDIUM").upper()
        badge_color = "#b91c1c" if sev in ("CRITICAL", "HIGH") else ("#d97706" if sev == "MEDIUM" else "#2563eb")
        sla = "24 Hours" if sev in ("CRITICAL", "HIGH") else ("7 Days" if sev == "MEDIUM" else "30 Days")

        findings_rows += f"""
        <tr>
          <td style="padding:8px;border:1px solid #ddd;font-weight:bold;color:{badge_color};">{html.escape(sev)}</td>
          <td style="padding:8px;border:1px solid #ddd;">{html.escape(sla)}</td>
          <td style="padding:8px;border:1px solid #ddd;"><strong>{html.escape(f.get('title', ''))}</strong><br><span style="font-size:11px;color:#4b5563;">{html.escape(f.get('remediation_text', ''))}</span></td>
          <td style="padding:8px;border:1px solid #ddd;font-family:monospace;font-size:11px;word-break:break-all;">{html.escape(f.get('resource_id', ''))}</td>
        </tr>
        """

    return f"""
    <html>
    <body style="font-family:Arial,sans-serif;color:#1f2937;line-height:1.5;">
      <div style="max-width:820px;margin:0 auto;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;">
        <div style="background:#7f1d1d;color:#ffffff;padding:20px 24px;">
          <h2 style="margin:0;">[CRITICAL PRIORITY] AWS Account Security Posture Alert</h2>
          <p style="margin:6px 0 0;color:#fecaca;">Account: {html.escape(meta.get('AccountName', account_id))} ({html.escape(account_id)}) | Date: {html.escape(date_str)}</p>
        </div>

        <div style="padding:24px;">
          <p>Dear <strong>{html.escape(meta.get('AccountOwnerName', 'Account Owner'))}</strong> (<code>{html.escape(meta.get('AccountOwnerEmail', ''))}</code>) and <strong>{html.escape(meta.get('SecurityOwnerName', 'Security Owner'))}</strong> (<code>{html.escape(meta.get('SecurityOwnerEmail', ''))}</code>),</p>
          <p>Central Security Operations detected critical security compliance findings in your AWS account <strong>{html.escape(account_id)}</strong> (Business Unit: <strong>{html.escape(meta.get('BusinessUnit', 'Enterprise'))}</strong>).</p>

          <ul>
            <li><strong>Critical Severity (SLA: Immediate / 24h):</strong> {crit}</li>
            <li><strong>High Severity (SLA: 24 Hours):</strong> {high}</li>
            <li><strong>Medium Severity (SLA: 7 Days):</strong> {med}</li>
            <li><strong>Low Severity (SLA: 30 Days):</strong> {low}</li>
          </ul>

          <p>Filter by Account ID <code>{html.escape(account_id)}</code> in the <a href="{html.escape(QUICKSIGHT_DASHBOARD_URL)}">Centralized QuickSight CSPM Dashboard</a> for live tracking.</p>

          <table style="width:100%;border-collapse:collapse;font-size:12px;margin-top:16px;">
            <thead>
              <tr style="background:#f8fafc;">
                <th style="padding:8px;border:1px solid #ddd;text-align:left;">Severity</th>
                <th style="padding:8px;border:1px solid #ddd;text-align:left;">SLA</th>
                <th style="padding:8px;border:1px solid #ddd;text-align:left;">Finding & Remediation Guidance</th>
                <th style="padding:8px;border:1px solid #ddd;text-align:left;">Affected Resource</th>
              </tr>
            </thead>
            <tbody>{findings_rows}</tbody>
          </table>
        </div>
      </div>
    </body>
    </html>
    """


def lambda_handler(event, context):
    mode = event["mode"]
    payload_key = event["payload_key"]
    summary = event["summary"]

    obj = s3.get_object(Bucket=REPORTS_BUCKET, Key=payload_key)
    payload = json.loads(obj["Body"].read().decode("utf-8"))
    date_str = payload["date_str"]

    # STAGE 1: Send 1 Executive Summary Email to Central Security Team
    if mode == "SECURITY_TEAM":
        csv_url = event["csv_url"]
        html_body = build_security_team_html(summary, csv_url)
        sev = summary["severity_counts"]
        crit_high = sev.get("CRITICAL", 0) + sev.get("HIGH", 0)

        ses.send_email(
            Source=SENDER_EMAIL,
            Destination={"ToAddresses": [SECURITY_TEAM_EMAIL]},
            Message={
                "Subject": {
                    "Data": f"[CSPM Executive Digest] {summary['date']} - {crit_high} Critical/High across {summary['total_affected_accounts']} AWS Accounts",
                    "Charset": "UTF-8"
                },
                "Body": {"Html": {"Data": html_body, "Charset": "UTF-8"}}
            }
        )
        return {"status": "SENT_TO_SECURITY_TEAM", "recipient": SECURITY_TEAM_EMAIL}

    # STAGE 2: Sort by CRITICAL severity first; send ONLY top MAX_CRITICAL_TEST_EMAILS (5) to testing inbox
    if mode == "ACCOUNT_OWNERS":
        accounts_map = payload.get("accounts", {})
        metadata_map = load_all_account_metadata()
        history_table = dynamodb.Table(ALERT_HISTORY_TABLE)

        sorted_accounts = sorted(
            accounts_map.items(),
            key=lambda item: (
                item[1]["counts"].get("CRITICAL", 0),
                item[1]["counts"].get("HIGH", 0),
                item[1]["counts"].get("MEDIUM", 0)
            ),
            reverse=True
        )

        critical_emails_sent = 0
        dedup_skipped_count = 0
        audited_remaining_count = 0
        expires_at = int(time.time()) + (7 * 86400)

        for account_id, account_data in sorted_accounts:
            alert_key = f"{account_id}#{date_str}"

            existing = history_table.get_item(Key={"AlertKey": alert_key}).get("Item")
            if existing:
                dedup_skipped_count += 1
                continue

            meta = metadata_map.get(account_id, {
                "AccountId": account_id,
                "AccountName": account_data.get("account_name", account_id),
                "BusinessUnit": "Enterprise",
                "AccountOwnerName": "Account Owner",
                "AccountOwnerEmail": DEMO_OWNER_RECIPIENT_EMAIL,
                "SecurityOwnerName": "Security Owner",
                "SecurityOwnerEmail": DEMO_OWNER_RECIPIENT_EMAIL
            })

            counts = account_data["counts"]
            crit_count = counts.get("CRITICAL", 0)
            high_count = counts.get("HIGH", 0)
            intended_recipients = list({meta["AccountOwnerEmail"], meta["SecurityOwnerEmail"]})

            if crit_count > 0 and critical_emails_sent < MAX_CRITICAL_TEST_EMAILS:
                html_body = build_account_owner_html(account_id, meta, account_data, date_str)
                subject = (
                    f"[CRITICAL Alert #{critical_emails_sent + 1}/{MAX_CRITICAL_TEST_EMAILS}][AWS {account_id}] "
                    f"{crit_count} Critical, {high_count} High, {counts.get('MEDIUM', 0)} Med"
                )

                is_dummy_domain = any(addr.endswith("@enterprise-cspm-demo.com") for addr in intended_recipients)
                target_recipients = [DEMO_OWNER_RECIPIENT_EMAIL] if is_dummy_domain else intended_recipients

                ses.send_email(
                    Source=SENDER_EMAIL,
                    Destination={"ToAddresses": target_recipients},
                    Message={
                        "Subject": {"Data": subject, "Charset": "UTF-8"},
                        "Body": {"Html": {"Data": html_body, "Charset": "UTF-8"}}
                    }
                )
                critical_emails_sent += 1
                delivery_status = f"DELIVERED_CRITICAL_ALERT_TO_{target_recipients[0]}"
            else:
                audited_remaining_count += 1
                delivery_status = "SIMULATED_DISPATCH_AUDITED_IN_DYNAMODB"

            history_table.put_item(
                Item={
                    "AlertKey": alert_key,
                    "AccountId": account_id,
                    "IntendedRecipients": intended_recipients,
                    "CriticalCount": crit_count,
                    "HighCount": high_count,
                    "Status": delivery_status,
                    "ExpiresAt": expires_at
                }
            )

        return {
            "status": "STAGE2_COMPLETED",
            "total_affected_accounts": len(accounts_map),
            "critical_emails_sent_to_test_inbox": critical_emails_sent,
            "remaining_accounts_audited_in_dynamodb": audited_remaining_count,
            "dedup_skipped": dedup_skipped_count
        }

    raise ValueError(f"Unsupported mode: {mode}")