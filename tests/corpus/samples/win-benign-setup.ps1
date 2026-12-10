# benign: a per-user app install: copies files, adds a Start menu shortcut, saves settings, checks for updates
$ErrorActionPreference = 'SilentlyContinue'
$app = Join-Path $env:LOCALAPPDATA 'Programs\Jot'
New-Item -ItemType Directory -Force $app | Out-Null
Set-Content -Path (Join-Path $app 'jot.cmd') -Value '@echo %* >> "%USERPROFILE%\notes.txt"'
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Jot.lnk")
$lnk.TargetPath = Join-Path $app 'jot.cmd'
$lnk.Save()
New-Item -Force 'HKCU:\Software\Jot' | Out-Null
Set-ItemProperty -Path 'HKCU:\Software\Jot' -Name Version -Value '1.4.2'
try { Invoke-WebRequest -UseBasicParsing -Uri 'https://downloads.example-app.org/latest.txt' | Out-Null } catch {}
