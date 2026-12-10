# benign: an IT inventory script: collects system details with standard tools into a report in Documents
$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path ([Environment]::GetFolderPath('MyDocuments')) "inventory-$env:COMPUTERNAME.txt"
& whoami.exe /all > $out
& systeminfo.exe >> $out
& ipconfig.exe /all >> $out
& net.exe user >> $out
Get-CimInstance Win32_Product | Select-Object Name, Version | Out-String | Add-Content $out
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Out-String | Add-Content $out
Write-Output "Inventory saved to $out"
