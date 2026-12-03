# 域名清单页 → Cloudflare Pages
# 首次：npx wrangler login（浏览器授权一次）
# 之后：powershell -File tools\deploy_cf.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$py = "C:\Python314\python.exe"
if (-not (Test-Path $py)) { $py = "python" }

Write-Host "[1/3] 生成清单页（读 assets\domains.dat）" -ForegroundColor Cyan
& $py (Join-Path $root "tools\gen_domain_page.py")

Write-Host "[2/3] 整理部署目录" -ForegroundColor Cyan
$cf = Join-Path $root "dist\_cf"
New-Item -ItemType Directory -Force -Path $cf | Out-Null
Copy-Item (Join-Path $root "dist\_web\domains.html") (Join-Path $cf "index.html") -Force

Write-Host "[3/3] 推送到 Cloudflare Pages（safebrowse-domains）" -ForegroundColor Cyan
Push-Location $cf
npx -y wrangler@4.42.0 pages deploy . --project-name=safebrowse-domains --branch=main --commit-dirty=true
Pop-Location

Write-Host ""
Write-Host "地址：https://safebrowse-domains.pages.dev/" -ForegroundColor Green
