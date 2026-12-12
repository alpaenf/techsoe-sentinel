# TechSoe Sentinel — 1-Line Windows Installer
# Usage: irm https://raw.githubusercontent.com/alpaenf/techsoe-sentinel/main/scripts/install.ps1 | iex

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "alpaenf/techsoe-sentinel"
$InstallRoot = Join-Path $env:USERPROFILE ".techsoe-sentinel"
$BinDir = Join-Path $InstallRoot "bin"
$Target = "x86_64-pc-windows-msvc"

Write-Host ""
Write-Host "  TECHSOE SENTINEL — Windows Installer" -ForegroundColor Cyan
Write-Host "  A Security Product by TechSoe (https://techsoe.com)" -ForegroundColor DarkGray
Write-Host ""

Write-Host "[1/4] Checking latest release from GitHub ($Repo)..." -ForegroundColor Cyan
$releaseApi = "https://api.github.com/repos/$Repo/releases/latest"
$release = Invoke-RestMethod -Uri $releaseApi -Headers @{ "User-Agent" = "techsoe-sentinel-installer" }
$tag = $release.tag_name
$asset = $release.assets | Where-Object { $_.name -like "*$Target.zip" } | Select-Object -First 1

if (-not $asset) {
    throw "Could not find Windows release archive (*$Target.zip) in release $tag."
}

$tempZip = Join-Path $env:TEMP $asset.name
$tempExtract = Join-Path $env:TEMP ("techsoe-sentinel-install-" + [Guid]::NewGuid().ToString("N"))

Write-Host "[2/4] Downloading $($asset.name) ($tag)..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tempZip -UseBasicParsing

Write-Host "[3/4] Extracting binary, rules, integrations, and agents to $BinDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
Expand-Archive -Path $tempZip -DestinationPath $tempExtract -Force

$exeFile = Get-ChildItem -Path $tempExtract -Recurse -Filter "techsoe-sentinel.exe" | Select-Object -First 1
if (-not $exeFile) {
    throw "techsoe-sentinel.exe was not found inside downloaded archive."
}

$sourceRoot = $exeFile.Directory.FullName
Copy-Item -Path $exeFile.FullName -Destination (Join-Path $BinDir "techsoe-sentinel.exe") -Force

foreach ($dirName in @("rules", "integrations", "agents")) {
    $src = Join-Path $sourceRoot $dirName
    $dst = Join-Path $InstallRoot $dirName
    if (Test-Path $src) {
        if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
        Copy-Item -Recurse -Force -Path $src -Destination $dst
    }
}

Remove-Item -Force $tempZip -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $tempExtract -ErrorAction SilentlyContinue

Write-Host "[4/4] Adding $BinDir to User PATH..." -ForegroundColor Cyan
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
$parts = $userPath -split ';' | Where-Object { $_ -ne "" }
if ($parts -notcontains $BinDir) {
    $newUserPath = ($parts + $BinDir) -join ';'
    [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
}

# Also add to current PowerShell session so it works immediately without restarting
if (($env:Path -split ';') -notcontains $BinDir) {
    $env:Path = "$BinDir;$env:Path"
}

Write-Host ""
Write-Host "  TechSoe Sentinel $tag installed successfully!" -ForegroundColor Green
Write-Host "  Try running right now:" -ForegroundColor White
Write-Host "    techsoe-sentinel --version" -ForegroundColor Cyan
Write-Host "    techsoe-sentinel init" -ForegroundColor Cyan
Write-Host "    techsoe-sentinel scan . --dashboard --open" -ForegroundColor Cyan
Write-Host ""
