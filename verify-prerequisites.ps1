$ErrorActionPreference = 'Continue'
Write-Host 'AD SHATHI local prerequisites' -ForegroundColor Cyan
node --version
npm.cmd --version
Write-Host 'PostgreSQL command availability:' -ForegroundColor Cyan
Get-Command psql -ErrorAction SilentlyContinue | Select-Object Source
Write-Host 'Open the backend folder in VS Code, then follow START_HERE_HINGLISH.txt.' -ForegroundColor Green
