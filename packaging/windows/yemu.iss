; Inno Setup script for YEMU. Built by scripts/build.py --installer (or the release workflow):
;   iscc /DAppVersion=0.5.0 /DSourceDir=..\..\dist\YEMU /DOutputDir=..\..\dist packaging\windows\yemu.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\dist\YEMU"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
AppId={{7B0F3C52-9E2B-4B7A-9D55-3E4D2A1F9C11}
AppName=YEMU
AppVersion={#AppVersion}
AppPublisher=Armaan Guha
VersionInfoVersion={#AppVersion}
VersionInfoProductName=YEMU
VersionInfoProductVersion={#AppVersion}
VersionInfoDescription=YEMU setup
AppPublisherURL=https://github.com/ogshrug/YEMU
AppSupportURL=https://github.com/ogshrug/YEMU/issues
DefaultDirName={autopf}\YEMU
DefaultGroupName=YEMU
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
; what YEMU downloads, before the tasks page that turns each download off
InfoBeforeFile=privacy.txt
OutputDir={#OutputDir}
OutputBaseFilename=YEMU-{#AppVersion}-windows-x64-setup
SetupIconFile=..\..\yemu\gui\assets\yemu.ico
UninstallDisplayIcon={app}\yemu-gui.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; per-user install by default (no admin needed); admins can choose all users
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "addtopath"; Description: "Add the yemu command-line tool to PATH"; GroupDescription: "Command line:"
; downloads (see the privacy page); written to {app}\install-defaults.toml, and each can be changed in Settings.
; Silent installs: /MERGETASKS="!updatecheck,!rulesupdate,!intelupdate" turns them off.
Name: "updatecheck"; Description: "Check GitHub for new YEMU versions at startup"; GroupDescription: "Downloads (YEMU collects nothing about you; see the privacy page):"
Name: "rulesupdate"; Description: "Download and update the YARA and capa rules from GitHub"; GroupDescription: "Downloads (YEMU collects nothing about you; see the privacy page):"
Name: "intelupdate"; Description: "Download abuse.ch threat-intelligence lists (matched on this computer)"; GroupDescription: "Downloads (YEMU collects nothing about you; see the privacy page):"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\YEMU"; Filename: "{app}\yemu-gui.exe"
Name: "{group}\Uninstall YEMU"; Filename: "{uninstallexe}"
Name: "{autodesktop}\YEMU"; Filename: "{app}\yemu-gui.exe"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "{code:EnvKey}"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; \
  Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[UninstallDelete]
Type: files; Name: "{app}\install-defaults.toml"

[Run]
Filename: "{app}\yemu-gui.exe"; Description: "Launch YEMU"; Flags: nowait postinstall skipifsilent

[Code]
function EnvKey(Param: String): String;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NeedsAddPath(Dir: String): Boolean;
var
  Paths: String;
  RootKey: Integer;
begin
  if IsAdminInstallMode then RootKey := HKEY_LOCAL_MACHINE else RootKey := HKEY_CURRENT_USER;
  if not RegQueryStringValue(RootKey, EnvKey(''), 'Path', Paths) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') = 0;
end;

function TomlBool(Task: String): String;
begin
  if WizardIsTaskSelected(Task) then Result := 'true' else Result := 'false';
end;

// the privacy page's choices, as starting values for every user (yemu/config.py reads INSTALL_CHOICES from it)
procedure CurStepChanged(CurStep: TSetupStep);
var
  Text: String;
begin
  if CurStep <> ssPostInstall then exit;
  Text := '# Written by the YEMU installer from its privacy page. Each user''s own config.toml overrides these.' + #13#10 +
    '[updates]' + #13#10 + 'check_on_startup = ' + TomlBool('updatecheck') + #13#10 + #13#10 +
    '[rules]' + #13#10 + 'auto_update = ' + TomlBool('rulesupdate') + #13#10 + #13#10 +
    '[intel]' + #13#10 + 'auto_update = ' + TomlBool('intelupdate') + #13#10;
  if not SaveStringToFile(ExpandConstant('{app}\install-defaults.toml'), Text, False) then
    Log('Could not write install-defaults.toml');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Paths, Dir: String;
  RootKey, P: Integer;
begin
  if CurUninstallStep <> usPostUninstall then exit;
  if IsAdminInstallMode then RootKey := HKEY_LOCAL_MACHINE else RootKey := HKEY_CURRENT_USER;
  Dir := ExpandConstant('{app}');
  if RegQueryStringValue(RootKey, EnvKey(''), 'Path', Paths) then
  begin
    P := Pos(';' + Uppercase(Dir), Uppercase(Paths));
    if P > 0 then
    begin
      Delete(Paths, P, Length(Dir) + 1);
      RegWriteExpandStringValue(RootKey, EnvKey(''), 'Path', Paths);
    end;
  end;
end;
