$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

if (-not (Test-Path (Join-Path $ProjectRoot 'package.json'))) {
    throw 'Run this script from inside the backend_adShathi folder.'
}

$Node = Get-Command node -ErrorAction SilentlyContinue
if (-not $Node) {
    throw 'Node.js was not found. Install Node.js first, then reopen PowerShell.'
}

$EnvPath = Join-Path $ProjectRoot '.env'
if (Test-Path $EnvPath) {
    Write-Host 'An existing .env file was found.' -ForegroundColor Yellow
    $answer = Read-Host 'Create a timestamped backup and replace it with fresh local credentials? (Y/N)'
    if ($answer -notin @('Y', 'y', 'YES', 'yes')) {
        Write-Host 'No changes made. Your existing .env file was kept.' -ForegroundColor Yellow
        exit 0
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    Copy-Item $EnvPath (Join-Path $ProjectRoot ".env.backup-$stamp")
}

function New-UrlSafeSecret([int]$Bytes) {
    $value = & node -e "process.stdout.write(require('node:crypto').randomBytes($Bytes).toString('base64url'))"
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($value)) {
        throw 'Could not generate a secure random value using Node.js.'
    }
    return $value.Trim()
}

$dbPassword = New-UrlSafeSecret 24
$jwtSecret = New-UrlSafeSecret 48
$adminPassword = New-UrlSafeSecret 20

$lines = @(
    '# AD SHATHI local development environment. Do not share or commit this file.'
    'NODE_ENV=development'
    'API_PORT=4000'
    'WEB_ORIGIN=http://localhost:3000'
    "DATABASE_URL=postgresql://adshathi_app:$dbPassword@localhost:5432/adshathi_node"
    "JWT_SECRET=$jwtSecret"
    'COOKIE_SECURE=false'
    'COOKIE_SAME_SITE=lax'
    'SESSION_DAYS=7'
    'PAYMENT_MODE=mock'
    'ADMIN_EMAIL=admin@adshathi.local'
    "ADMIN_PASSWORD=$adminPassword"
    'ADMIN_NAME=AD SHATHI Master Admin'
)

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($EnvPath, $lines, $utf8NoBom)

Write-Host ''
Write-Host 'Local .env file created successfully.' -ForegroundColor Green
Write-Host 'IMPORTANT: Set the PostgreSQL role password to the exact DATABASE PASSWORD shown below.' -ForegroundColor Yellow
Write-Host 'pgAdmin: Servers > PostgreSQL 17 > Login/Group Roles > adshathi_app > Properties > Definition.'
Write-Host ''
Write-Host "DATABASE: adshathi_node"
Write-Host "DATABASE USER: adshathi_app"
Write-Host "DATABASE PASSWORD: $dbPassword" -ForegroundColor Yellow
Write-Host ''
Write-Host "MASTER ADMIN EMAIL: admin@adshathi.local"
Write-Host "MASTER ADMIN PASSWORD: $adminPassword" -ForegroundColor Yellow
Write-Host ''
Write-Host 'JWT_SECRET was generated and saved privately in .env.'
Write-Host 'Save the displayed database and admin passwords in a password manager. Do not send them in chat.' -ForegroundColor Cyan
Write-Host 'Do not run this script again after creating the Master Admin, unless you intentionally rotate credentials.' -ForegroundColor Cyan
Write-Host ''
Write-Host 'Next: create database adshathi_node with owner adshathi_app, set the role password above, then run npm.cmd run db:migrate from this backend folder.' -ForegroundColor Green
