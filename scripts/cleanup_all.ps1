param(
    [Parameter(Mandatory=$true)]
    [string]$Email,

    [switch]$KeepQuickSightSubscription
)

$ErrorActionPreference = "Continue"
$ROOT = Split-Path -Parent $PSScriptRoot
Set-Location $ROOT

$ACCOUNT_ID = aws sts get-caller-identity --query "Account" --output text
$STATE_BUCKET = "enterprise-cspm-tfstate-$ACCOUNT_ID"
$LOCK_TABLE = "enterprise-cspm-tfstate-lock"

$pyExe = Get-ChildItem -Path "$env:LOCALAPPDATA\Programs\Python", "C:\Python*", "C:\Program Files\Python*" -Filter "python.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName

Write-Host "=== Step 1/4: Deleting QuickSight Dashboard, Datasets, DataSource & Subscription ===" -ForegroundColor Cyan
if ($pyExe) {
    if ($KeepQuickSightSubscription) {
        & $pyExe scripts/cleanup_quicksight.py
    } else {
        & $pyExe scripts/cleanup_quicksight.py --delete-subscription
    }
}

Write-Host "`n=== Step 2/4: Dropping Athena SQL Views ===" -ForegroundColor Cyan
foreach ($v in @("vw_cspm_latest_findings", "vw_cspm_account_severity_summary", "vw_cspm_top_violated_controls")) {
    aws athena start-query-execution `
        --query-string "DROP VIEW IF EXISTS enterprise_cspm_db.$v" `
        --query-execution-context Database=enterprise_cspm_db `
        --work-group enterprise-cspm-workgroup `
        --region ap-south-1 *> $null
}
Start-Sleep -Seconds 4

Write-Host "`n=== Step 3/4: Destroying All Terraform AWS Infrastructure ===" -ForegroundColor Cyan
Set-Location "$ROOT\terraform"
terraform init -reconfigure -input=false -backend-config="bucket=$STATE_BUCKET" *> $null
terraform destroy -auto-approve `
    -var="sender_email=$Email" `
    -var="security_team_email=$Email" `
    -var="demo_owner_recipient_email=$Email"
if ($LASTEXITCODE -ne 0) { throw "Terraform destroy encountered an error." }

Write-Host "`n=== Step 4/4: Cleaning Up Remote S3 State Bucket & DynamoDB Lock Table ===" -ForegroundColor Cyan
if ($pyExe) {
    & $pyExe -c "
import boto3
s3 = boto3.resource('s3', region_name='ap-south-1')
bucket = s3.Bucket('$STATE_BUCKET')
try:
    bucket.object_versions.delete()
    bucket.delete()
    print('[OK] Deleted Remote State S3 Bucket: $STATE_BUCKET')
except Exception as e:
    print('[SKIP] Remote State Bucket cleanup:', e)
"
}
aws dynamodb delete-table --table-name $LOCK_TABLE --region ap-south-1 *> $null

Set-Location $ROOT
Remove-Item -Path "response_*.json" -ErrorAction SilentlyContinue
Write-Host "`n[COMPLETE] All QuickSight, AWS CSPM, and Remote State resources have been destroyed!" -ForegroundColor Green
