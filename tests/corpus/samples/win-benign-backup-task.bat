@echo off
rem benign but persistent: sets up a nightly backup of the user's Documents with a scheduled task
mkdir "%LOCALAPPDATA%\NightlyBackup" 2>nul
echo robocopy "%USERPROFILE%\Documents" "%LOCALAPPDATA%\NightlyBackup\Documents" /MIR /R:1 /W:1 > "%LOCALAPPDATA%\NightlyBackup\backup.cmd"
schtasks /create /tn "Nightly Documents Backup" /tr "\"%LOCALAPPDATA%\NightlyBackup\backup.cmd\"" /sc daily /st 02:00 /f
call "%LOCALAPPDATA%\NightlyBackup\backup.cmd"
