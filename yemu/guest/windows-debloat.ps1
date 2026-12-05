# YEMU: trims a fresh Windows 11 analysis VM so it boots and settles faster, and stays quiet on the network.
# Run once as SYSTEM during provisioning, before the clean-baseline snapshot. Every step is best effort.
# It removes what an analysis never needs (consumer apps, background maintenance, telemetry, startup apps); the
# things samples expect on a real desktop (Edge, .NET, PowerShell, Office-style file handlers) stay.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Set-Policy($path, $name, $value) {
    New-Item -Path $path -Force | Out-Null
    New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null
}

# consumer apps, for every account and for new ones
$apps = 'Clipchamp.Clipchamp', 'Microsoft.BingNews', 'Microsoft.BingWeather', 'Microsoft.BingSearch',
    'Microsoft.GamingApp', 'Microsoft.GetHelp', 'Microsoft.Getstarted', 'Microsoft.MicrosoftOfficeHub',
    'Microsoft.MicrosoftSolitaireCollection', 'Microsoft.People', 'Microsoft.PowerAutomateDesktop',
    'Microsoft.Todos', 'Microsoft.WindowsFeedbackHub', 'Microsoft.Xbox.TCUI', 'Microsoft.XboxGameOverlay',
    'Microsoft.XboxGamingOverlay', 'Microsoft.XboxIdentityProvider', 'Microsoft.XboxSpeechToTextOverlay',
    'Microsoft.YourPhone', 'Microsoft.ZuneMusic', 'Microsoft.ZuneVideo', 'Microsoft.WindowsMaps',
    'MicrosoftCorporationII.QuickAssist', 'MicrosoftCorporationII.MicrosoftFamily', 'MSTeams',
    'Microsoft.OutlookForWindows', 'Microsoft.Copilot', 'Microsoft.Windows.DevHome', 'Microsoft.549981C3F5F10',
    'MicrosoftWindows.CrossDevice', 'Microsoft.WidgetsPlatformRuntime', 'MicrosoftWindows.Client.WebExperience'
$provisioned = Get-AppxProvisionedPackage -Online
foreach ($app in $apps) {
    $provisioned | Where-Object DisplayName -eq $app | Remove-AppxProvisionedPackage -Online -AllUsers | Out-Null
    Get-AppxPackage -AllUsers -Name $app | Remove-AppxPackage -AllUsers
}

# services that only do background work: prefetch tuning, search indexing, telemetry, maps, Xbox, error upload,
# Edge's updater
foreach ($svc in 'SysMain', 'WSearch', 'DiagTrack', 'dmwappushservice', 'MapsBroker', 'XblAuthManager',
    'XblGameSave', 'XboxNetApiSvc', 'XboxGipSvc', 'WerSvc', 'edgeupdate', 'edgeupdatem', 'RetailDemo',
    'lfsvc', 'PcaSvc', 'DPS', 'WdiServiceHost', 'WdiSystemHost', 'TrkWks', 'Fax') {
    Stop-Service $svc -Force
    Set-Service $svc -StartupType Disabled
}

# scheduled maintenance that wakes up right after boot
$tasks = '\Microsoft\Windows\Defrag\', '\Microsoft\Windows\Application Experience\',
    '\Microsoft\Windows\Customer Experience Improvement Program\', '\Microsoft\Windows\DiskDiagnostic\',
    '\Microsoft\Windows\Maintenance\', '\Microsoft\Windows\Feedback\Siuf\', '\Microsoft\Windows\Maps\',
    '\Microsoft\Windows\CloudExperienceHost\', '\Microsoft\Windows\Windows Error Reporting\',
    '\Microsoft\Windows\.NET Framework\', '\Microsoft\Windows\Flighting\', '\Microsoft\Windows\WwanSvc\'
foreach ($path in $tasks) { Get-ScheduledTask -TaskPath $path | Disable-ScheduledTask | Out-Null }
Get-ScheduledTask -TaskName 'MicrosoftEdgeUpdate*' | Disable-ScheduledTask | Out-Null
Get-ScheduledTask -TaskName 'OneDrive*' | Disable-ScheduledTask | Out-Null

# policies: no telemetry, consumer content, widgets, Copilot, web search, Edge preloading or OneDrive
$win = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
Set-Policy "$win\DataCollection" AllowTelemetry 0
Set-Policy "$win\CloudContent" DisableWindowsConsumerFeatures 1
Set-Policy "$win\CloudContent" DisableCloudOptimizedContent 1
Set-Policy "$win\CloudContent" DisableSoftLanding 1
Set-Policy "$win\Windows Search" AllowCortana 0
Set-Policy "$win\Windows Search" DisableWebSearch 1
Set-Policy "$win\Windows Search" ConnectedSearchUseWeb 0
Set-Policy "$win\WindowsCopilot" TurnOffWindowsCopilot 1
Set-Policy "$win\OneDrive" DisableFileSyncNGSC 1
Set-Policy "$win\System" EnableActivityFeed 0
Set-Policy "$win\System" EnableFirstLogonAnimation 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' AllowNewsAndInterests 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' StartupBoostEnabled 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' BackgroundModeEnabled 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' HideFirstRunExperience 1
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' UpdateDefault 0
Set-Policy 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' DelayedDesktopSwitchTimeout 0

# OneDrive: uninstall it, and stop its installer from running at every new logon
$setup = "$env:SystemRoot\System32\OneDriveSetup.exe"
if (Test-Path $setup) { Start-Process $setup -ArgumentList '/uninstall' -Wait }
& reg.exe load HKU\YemuDefault C:\Users\Default\NTUSER.DAT | Out-Null
& reg.exe delete 'HKU\YemuDefault\Software\Microsoft\Windows\CurrentVersion\Run' /v OneDriveSetup /f | Out-Null
[gc]::Collect()
& reg.exe unload HKU\YemuDefault | Out-Null
Get-ChildItem 'Registry::HKEY_USERS' | ForEach-Object {
    Remove-ItemProperty -Path "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run" -Name OneDrive
}

# power: never sleep or hibernate, high performance; no boot menu wait
powercfg /hibernate off
powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c
powercfg /change standby-timeout-ac 0
powercfg /change monitor-timeout-ac 0
bcdedit /timeout 0 | Out-Null

# let the .NET native image queue finish now rather than after every boot from the snapshot
Get-ChildItem "$env:SystemRoot\Microsoft.NET\Framework*\v4*\ngen.exe" | ForEach-Object {
    & $_.FullName executequeueditems /nologo /silent | Out-Null
}
'YEMU_DEBLOAT_OK'
