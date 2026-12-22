# YEMU's stand-in for a person at a Windows guest (yemu/core/interactivity.py starts it in the analyst's desktop):
# it opens what the sample lured the user into opening - an email's attachments, the links in its documents, the
# files those links download - and clicks through installer and security dialogs. It runs twice: -Mode open as
# the analyst's limited token, so what it opens has the rights a double-click gives, and -Mode click elevated,
# because an elevated installer's buttons can't be pressed from a lower integrity level. Everything it opens is started
# from the stage folder, whose path names the sample, so the sample's process tree takes it in; this script's own
# command line doesn't, so it isn't in the tree. Each step goes to the log as a line of JSON.
param([Parameter(Mandatory = $true)][string]$Config, [ValidateSet('open', 'click')][string]$Mode = 'open')

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$cfg = Get-Content -Raw -LiteralPath $Config | ConvertFrom-Json
$log = "$($cfg.log).$Mode"  # one log each: the two never write the same file

function Write-Step([string]$kind, [string]$text) {
    $line = [ordered]@{ t = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0; kind = $kind; text = $text }
    Add-Content -LiteralPath $log -Value ($line | ConvertTo-Json -Compress) -Encoding UTF8
}

function Get-SafeName([string]$name, [string]$folder = $cfg.stages) {
    $name = ($name -split '[\\/]')[-1]
    $name = [regex]::Replace($name, '[\x00-\x1f<>:"/\\|?*%^&!`'';$]', '_').Trim(' .')
    if (-not $name) { $name = 'download' }
    if ($name.Length -gt 100) { $name = $name.Substring($name.Length - 100) }
    $dest = Join-Path $folder $name
    $n = 1
    while (Test-Path -LiteralPath $dest) {
        $n++
        $dest = Join-Path $folder ('{0} ({1}){2}' -f [IO.Path]::GetFileNameWithoutExtension($name), $n,
            [IO.Path]::GetExtension($name))
    }
    $dest
}

# documents a browser or a viewer shows: opened from Downloads, as a person would have them, so the viewer (Edge,
# for a PDF) isn't taken for one of the sample's processes. Their links are followed by this script, not the viewer.
$viewed = @('.pdf', '.htm', '.html', '.mht', '.mhtml', '.svg', '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp',
    '.txt', '.csv', '.xml', '.json')
$downloads = Join-Path $env:USERPROFILE 'Downloads'
$seen = @{}  # files in Downloads that are already handled

# a double-click: the file's default action. Programs, scripts and Office files start with their own path in the
# command line, which names the stage folder and so the sample. A shortcut's target doesn't, so it goes through
# cmd, whose command line does. Stage paths are YEMU's own (no quotes, % or & in them): nothing reaches cmd as syntax.
function Open-Stage([string]$path) {
    $ext = [IO.Path]::GetExtension($path).ToLower()
    if ($viewed -contains $ext) {
        New-Item -ItemType Directory -Force $downloads | Out-Null
        $dest = Get-SafeName (Split-Path -Leaf $path) $downloads
        Copy-Item -LiteralPath $path -Destination $dest  # the mark of the web goes with it
        $seen[$dest] = $true
        $path = $dest
    }
    try {
        if ($viewed -contains $ext) {
            Start-Process -FilePath $path -ErrorAction Stop
        } elseif ($ext -eq '.ps1') {
            # what "Run with PowerShell" does
            Start-Process powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$path`"" `
                -ErrorAction Stop
        } elseif ($ext -eq '.lnk' -or $ext -eq '.url') {
            Start-Process cmd.exe -ArgumentList '/d', '/c', 'start', '""', "`"$path`"" -WindowStyle Hidden -ErrorAction Stop
        } else {
            Start-Process -FilePath $path -ErrorAction Stop
        }
        Write-Step 'open' $path
    } catch {
        Write-Step 'open-failed' "$path ($($_.Exception.Message))"
    }
}

function Set-WebMark([string]$path, [string]$url) {
    Set-Content -LiteralPath $path -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=$url"
}

$downloadable = '^(text/html|application/xhtml)'
function Follow-Link([string]$url) {
    $tmp = Join-Path $cfg.stages ('.download-' + [guid]::NewGuid().ToString('N'))
    try {
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing -MaximumRedirection 5 -TimeoutSec 20 -OutFile $tmp `
            -PassThru -UserAgent $cfg.user_agent
    } catch {
        Remove-Item -LiteralPath $tmp -Force
        Write-Step 'link-failed' "$url ($($_.Exception.Message))"
        return
    }
    $type = "$($r.Headers['Content-Type'])"
    $disposition = "$($r.Headers['Content-Disposition'])"
    if ($type -match $downloadable -and $disposition -notmatch '^\s*attachment') {
        Remove-Item -LiteralPath $tmp -Force
        Start-Process $url  # a page: the browser shows it
        Write-Step 'page' $url
        return
    }
    $name = ''
    if ($disposition -match 'filename\*?=\s*"?(?:UTF-8'''')?([^";]+)') { $name = [uri]::UnescapeDataString($Matches[1]) }
    if (-not $name) { $name = [uri]::UnescapeDataString(([uri]$r.BaseResponse.ResponseUri).Segments[-1]) }
    $dest = Get-SafeName $name
    Move-Item -LiteralPath $tmp -Destination $dest -Force
    Set-WebMark $dest $url  # as a browser leaves it
    Write-Step 'download' "$url -> $dest ($((Get-Item -LiteralPath $dest).Length) bytes)"
    Open-Stage $dest
}

# --- dialogs -------------------------------------------------------------------------------------------------
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$A = [Windows.Automation.AutomationElement]
$want = @{}
foreach ($n in @('next', 'next >', 'install', 'install now', 'i agree', 'i accept', 'accept', 'agree', 'yes', 'ok',
        'run', 'run anyway', 'open', 'allow', 'allow access', 'enable content', 'enable editing', 'enable macros',
        'finish', 'continue', 'keep', 'keep anyway', 'extract', 'more info', 'just once', 'unblock')) { $want[$n] = $true }
# the desktop, the taskbar, File Explorer, the Start menu, browsers and Procmon: never clicked in
$skip = @('Progman', 'WorkerW', 'Shell_TrayWnd', 'Shell_SecondaryTrayWnd', 'CabinetWClass', 'ExploreWClass',
    'Windows.UI.Core.CoreWindow', 'Chrome_WidgetWin_1', 'MozillaWindowClass', 'PROCMON_WINDOW_CLASS',
    'NotifyIconOverflowWindow', 'TopLevelWindowForOverflowXamlIsland', 'ConsoleWindowClass', 'CASCADIA_HOSTING_WINDOW_CLASS')
$clickable = New-Object Windows.Automation.OrCondition(
    (New-Object Windows.Automation.PropertyCondition($A::ControlTypeProperty, [Windows.Automation.ControlType]::Button)),
    (New-Object Windows.Automation.PropertyCondition($A::ControlTypeProperty, [Windows.Automation.ControlType]::Hyperlink)),
    (New-Object Windows.Automation.PropertyCondition($A::ControlTypeProperty, [Windows.Automation.ControlType]::RadioButton)),
    (New-Object Windows.Automation.PropertyCondition($A::ControlTypeProperty, [Windows.Automation.ControlType]::CheckBox)),
    (New-Object Windows.Automation.PropertyCondition($A::ClassNameProperty, 'Button')))
# without UIA's Win32 proxies (as in a scheduled task), a classic dialog's buttons show up as panes of class Button;
# those are clicked by telling their dialog they were (WM_COMMAND, BN_CLICKED: BM_CLICK needs the dialog in the
# foreground), and their style says whether they're push buttons, check boxes or radio buttons
Add-Type -Namespace YEMU -Name Win32 -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr w, IntPtr l);
[DllImport("user32.dll")] public static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint msg, IntPtr w, IntPtr l, uint flags, uint timeout, out IntPtr result);
[DllImport("user32.dll")] public static extern int GetWindowLongW(IntPtr hWnd, int index);
[DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr hWnd);
[DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
'@
# a person's pointer is on the button they press; some samples check (pafish's "plausible" dialog confirmation)
function Point-At($c) {
    $r = $c.Current.BoundingRectangle
    if (-not $r.IsEmpty) { [void][YEMU.Win32]::SetCursorPos([int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2)) }
}
function Get-Win32Type($c) {
    $h = [IntPtr]$c.Current.NativeWindowHandle
    if ($h -eq [IntPtr]::Zero) { return $null }
    switch ([YEMU.Win32]::GetWindowLongW($h, -16) -band 0xF) {  # GWL_STYLE, BS_TYPEMASK
        { $_ -in 0, 1 } { return 'ControlType.Button' }
        { $_ -in 2, 3, 5, 6 } { return 'ControlType.CheckBox' }
        { $_ -in 4, 9 } { return 'ControlType.RadioButton' }
    }
    return $null
}
function Invoke-Win32($c, [switch]$Check) {
    $h = [IntPtr]$c.Current.NativeWindowHandle
    if ($Check) { [void][YEMU.Win32]::PostMessageW($h, 0x00F1, [IntPtr]1, [IntPtr]::Zero) }  # BM_SETCHECK, checked
    $id = [YEMU.Win32]::GetDlgCtrlID($h) -band 0xFFFF  # BN_CLICKED is 0, the high word
    [void][YEMU.Win32]::PostMessageW([YEMU.Win32]::GetParent($h), 0x0111, [IntPtr]$id, $h)
}
function Test-Win32Checked($c) {
    $r = [IntPtr]::Zero
    [void][YEMU.Win32]::SendMessageTimeoutW([IntPtr]$c.Current.NativeWindowHandle, 0x00F0, [IntPtr]::Zero, [IntPtr]::Zero, 2, 500, [ref]$r)
    return $r -ne [IntPtr]::Zero  # BM_GETCHECK
}
$clicked = @{}
$accept = '^(i )?(accept|agree)|^i (accept|agree)'

function Click-Dialogs {
    $windows = $A::RootElement.FindAll([Windows.Automation.TreeScope]::Children, [Windows.Automation.Condition]::TrueCondition)
    foreach ($w in $windows) {
        try {
            if ($w.Current.ProcessId -eq $PID -or $skip -contains $w.Current.ClassName) { continue }
            $title = $w.Current.Name
            $controls = $w.FindAll([Windows.Automation.TreeScope]::Descendants, $clickable)
        } catch { continue }
        foreach ($c in $controls) {
            try {
                $name = ($c.Current.Name -replace '&', '').Trim()
                $low = $name.ToLower()
                $type = $c.Current.ControlType.ProgrammaticName
                $win32 = $false
                if ($type -eq 'ControlType.Pane') {
                    $type = Get-Win32Type $c
                    $win32 = $true
                    if (-not $type) { continue }
                }
                if (-not $c.Current.IsEnabled -or $c.Current.IsOffscreen) { continue }
                $key = "$($w.Current.ProcessId)|$title|$type|$low"
                if ($clicked[$key] -ge 3) { continue }
                if ($type -eq 'ControlType.RadioButton') {
                    if ($low -notmatch $accept) { continue }
                    if ($win32) { if (Test-Win32Checked $c) { continue }; Invoke-Win32 $c -Check }
                    else { $c.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select() }
                } elseif ($type -eq 'ControlType.CheckBox') {
                    if ($low -notmatch $accept) { continue }
                    if ($win32) {
                        if (Test-Win32Checked $c) { continue }
                        Invoke-Win32 $c -Check
                    } else {
                        $t = $c.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern)
                        if ($t.Current.ToggleState -eq 'On') { continue }
                        $t.Toggle()
                    }
                } else {
                    if (-not $want.ContainsKey($low)) { continue }
                    Point-At $c
                    if ($win32) { Invoke-Win32 $c } else { $c.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() }
                }
                $clicked[$key] = 1 + [int]$clicked[$key]
                Write-Step 'click' "$name in `"$title`""
                Start-Sleep -Milliseconds 300
                return  # the window has changed: look again
            } catch { }
        }
    }
}

# --- the run -------------------------------------------------------------------------------------------------
if ($Mode -eq 'click') {
    while (-not (Test-Path -LiteralPath $cfg.stop)) {
        Click-Dialogs  # quickly: some samples' dialogs close themselves after 3 seconds
        Start-Sleep -Milliseconds 400
    }
    return
}
if (Test-Path -LiteralPath $downloads) { Get-ChildItem -LiteralPath $downloads -File | ForEach-Object { $seen[$_.FullName] = $true } }
foreach ($f in @($cfg.files)) {
    if (Test-Path -LiteralPath $cfg.stop) { return }
    Set-WebMark $f 'about:internet'  # a saved email attachment carries the mark of the web too
    Open-Stage $f
    Start-Sleep -Seconds $cfg.pause
}
foreach ($l in @($cfg.links)) {
    if (Test-Path -LiteralPath $cfg.stop) { return }
    Follow-Link $l
    Start-Sleep -Seconds $cfg.pause
}
Write-Step 'stages-done' ''
# then whatever the browser downloads (a page's link, an HTML attachment that builds a file): moved to the stage
# folder and opened, as a person would open what they just downloaded
while (-not (Test-Path -LiteralPath $cfg.stop)) {
    Start-Sleep -Seconds 2
    if (-not (Test-Path -LiteralPath $downloads)) { continue }
    foreach ($f in Get-ChildItem -LiteralPath $downloads -File) {
        if ($seen[$f.FullName] -or $f.Extension -in '.crdownload', '.partial', '.tmp', '.part' -or -not $f.Length) { continue }
        $seen[$f.FullName] = $true
        try { $dest = Get-SafeName $f.Name; Move-Item -LiteralPath $f.FullName -Destination $dest -ErrorAction Stop } catch { continue }
        Write-Step 'download' "browser: $($f.Name) -> $dest ($($f.Length) bytes)"
        Open-Stage $dest
    }
}
