param(
    [Parameter(Mandatory=$true)]
    [string]$Email,

    [switch]$UpgradeSystemTools
)

$ErrorActionPreference = "Continue"
$ROOT = Split-Path -Parent $PSScriptRoot
Set-Location $ROOT

function Test-AwsResource {
    param([string[]]$AwsArgs)
    & aws @AwsArgs *> $null
    return ($LASTEXITCODE -eq 0)
}

Write-Host "=== Step 1/8: Auto-Updating Python, Boto3, AWS CLI & Checking Tool Versions ===" -ForegroundColor Cyan

if ($UpgradeSystemTools -and (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Host "[INFO] Checking for AWS CLI & Terraform updates via winget..." -ForegroundColor Yellow
    winget upgrade --id Amazon.AWSCLI --silent --accept-package-agreements --accept-source-agreements *> $null
    winget upgrade --id Hashicorp.Terraform --silent --accept-package-agreements --accept-source-agreements *> $null
}

# Automatically pick the newest installed Python version (e.g., Python 3.14 / 3.13 / 3.12)
$pyExe = Get-ChildItem -Path "$env:LOCALAPPDATA\Programs\Python", "C:\Python*", "C:\Program Files\Python*" -Filter "python.exe" -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch "WindowsApps" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName

if (-not $pyExe) {
    throw "Python 3.x not found. Install Python from python.org first."
}

Write-Host "[INFO] Upgrading pip, boto3, and botocore to latest versions..." -ForegroundColor Yellow
& $pyExe -m pip install --upgrade pip boto3 botocore --quiet *> $null

$pyVer = & $pyExe --version
$awsVer = (aws --version 2>&1).ToString().Split(" ")[0]
$tfVer = (terraform -version | Select-Object -First 1)
Write-Host "[OK] Python    : $pyVer ($pyExe)" -ForegroundColor Green
Write-Host "[OK] AWS CLI   : $awsVer" -ForegroundColor Green
Write-Host "[OK] Terraform : $tfVer" -ForegroundColor Green

Write-Host "`n=== Step 2/8: Bootstrapping Production S3 Remote State Backend ===" -ForegroundColor Cyan
$ACCOUNT_ID = aws sts get-caller-identity --query "Account" --output text
if ($LASTEXITCODE -ne 0 -or -not $ACCOUNT_ID) {
    throw "Unable to verify AWS CLI credentials. Run 'aws configure' first."
}
$STATE_BUCKET = "enterprise-cspm-tfstate-$ACCOUNT_ID"

if (-not (Test-AwsResource @("s3api", "head-bucket", "--bucket", $STATE_BUCKET))) {
    aws s3api create-bucket --bucket $STATE_BUCKET --region ap-south-1 --create-bucket-configuration LocationConstraint=ap-south-1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to create S3 state bucket: $STATE_BUCKET" }
    aws s3api put-bucket-versioning --bucket $STATE_BUCKET --versioning-configuration Status=Enabled
    aws s3api put-public-access-block --bucket $STATE_BUCKET --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
    aws s3api put-bucket-encryption --bucket $STATE_BUCKET --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
    Write-Host "[OK] Created encrypted S3 Remote State Bucket: $STATE_BUCKET" -ForegroundColor Green
} else {
    Write-Host "[OK] Using existing S3 Remote State Bucket: $STATE_BUCKET" -ForegroundColor Green
}

Write-Host "`n=== Step 3/8: Upgrading Terraform Providers & Deploying AWS Infrastructure ===" -ForegroundColor Cyan
Set-Location "$ROOT\terraform"
terraform init -reconfigure -upgrade -input=false -backend-config="bucket=$STATE_BUCKET"
if ($LASTEXITCODE -ne 0) { throw "Terraform init/upgrade failed." }

terraform apply -auto-approve `
    -var="sender_email=$Email" `
    -var="security_team_email=$Email" `
    -var="demo_owner_recipient_email=$Email" `
    -var="max_critical_test_emails=5"
if ($LASTEXITCODE -ne 0) { throw "Terraform apply failed." }

$SFN_ARN = terraform output -raw step_function_arn
$LAKE_BUCKET = terraform output -raw cspm_data_lake_bucket
Set-Location $ROOT

Write-Host "`n=== Step 4/8: Checking Amazon SES Email Verification ===" -ForegroundColor Cyan
while ($true) {
    $status = aws ses get-identity-verification-attributes --identities $Email --region ap-south-1 --query "VerificationAttributes.*.VerificationStatus" --output text
    if ($status -match "Success") {
        Write-Host "[OK] SES Email Verified: $Email" -ForegroundColor Green
        break
    }
    Write-Host "[WAIT] Please click the Amazon SES Verification link sent to $Email (Checking again in 5s)..." -ForegroundColor Yellow
    Start-Sleep -Seconds 5
}

Write-Host "`n=== Step 5/8: Running Real-Time Collector Lambda ===" -ForegroundColor Cyan
aws lambda invoke --function-name enterprise-cspm-org-inventory-collector --region ap-south-1 response_collector.json | Out-Null
Get-Content response_collector.json

Write-Host "`n=== Step 6/8: Seeding 1,500 Member Accounts & ~4,500 Security Findings ===" -ForegroundColor Cyan
& $pyExe scripts/seed_1500_accounts_data.py
if ($LASTEXITCODE -ne 0) { throw "Failed to seed 1,500 accounts dataset." }

Write-Host "[INFO] Waiting 65 seconds for Kinesis Firehose to flush JSON files into S3 Data Lake..." -ForegroundColor Yellow
Start-Sleep -Seconds 65
aws s3 ls "s3://$LAKE_BUCKET/findings/" --recursive | Select-Object -First 5

Write-Host "`n=== Step 7/8: Creating Athena Views & Publishing QuickSight Dashboard ===" -ForegroundColor Cyan
& $pyExe scripts/setup_athena_and_quicksight.py --notification-email $Email
if ($LASTEXITCODE -ne 0) { throw "QuickSight setup failed." }

Write-Host "`n=== Step 8/8: Triggering Two-Stage Automated Email Workflow ===" -ForegroundColor Cyan
$EXEC_ARN = aws stepfunctions start-execution --state-machine-arn $SFN_ARN --query "executionArn" --output text
Start-Sleep -Seconds 25
aws stepfunctions describe-execution --execution-arn $EXEC_ARN --query "{Status:status, Output:output}" --output json

Write-Host "`n[ALL DONE] End-to-End 1,500-Account CSPM Deployment Succeeded! Remote tfstate stored in s3://$STATE_BUCKET/prod/enterprise-cspm.tfstate" -ForegroundColor Green
