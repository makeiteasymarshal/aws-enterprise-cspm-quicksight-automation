-- 1. Deduplicated Latest Findings View across all 1,500 AWS Accounts
CREATE OR REPLACE VIEW enterprise_cspm_db.vw_cspm_latest_findings AS
WITH ranked AS (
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
        generator_id,
        remediation_text,
        updated_at,
        ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY updated_at DESC) AS rn
    FROM enterprise_cspm_db.cspm_findings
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
    compliance_status,
    title,
    resource_type,
    resource_id,
    generator_id,
    remediation_text,
    updated_at
FROM ranked
WHERE rn = 1;

-- 2. Account-Level Severity Matrix (Used for QuickSight Pivot Table & Account Filter)
CREATE OR REPLACE VIEW enterprise_cspm_db.vw_cspm_account_severity_summary AS
SELECT
    aws_account_id,
    account_name,
    COUNT(*) AS total_findings,
    SUM(CASE WHEN severity_label = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
    SUM(CASE WHEN severity_label = 'HIGH' THEN 1 ELSE 0 END) AS high_count,
    SUM(CASE WHEN severity_label = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_count,
    SUM(CASE WHEN severity_label = 'LOW' THEN 1 ELSE 0 END) AS low_count,
    ROUND(
        100.0 - LEAST(100.0, (
            SUM(CASE WHEN severity_label = 'CRITICAL' THEN 10
                     WHEN severity_label = 'HIGH' THEN 5
                     WHEN severity_label = 'MEDIUM' THEN 2
                     ELSE 1 END) * 1.0
        )), 2
    ) AS estimated_security_score
FROM enterprise_cspm_db.vw_cspm_latest_findings
GROUP BY aws_account_id, account_name;

-- 3. Top Violated Controls View (Used for QuickSight Bar Chart)
CREATE OR REPLACE VIEW enterprise_cspm_db.vw_cspm_top_violated_controls AS
SELECT
    title,
    severity_label,
    COUNT(DISTINCT aws_account_id) AS impacted_accounts,
    COUNT(*) AS total_failed_resources
FROM enterprise_cspm_db.vw_cspm_latest_findings
GROUP BY title, severity_label
ORDER BY total_failed_resources DESC;