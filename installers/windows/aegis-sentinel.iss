; Aegis Sentinel - Windows installer (Inno Setup 6).
; Built by tools/make_installer.py, which passes the defines below:
;   python build.py --installer         (or: python tools/make_installer.py inno)
; Installs the PyInstaller folder build for the current user without
; administrator rights by default (%LOCALAPPDATA%\Programs\Aegis Sentinel);
; "Install for all users" in the first dialog asks for elevation instead.
; Per-user data (settings, .env, quarantine) is kept in the user's home folder
; by the app itself and is not removed on uninstall.

#ifndef AppVersion
  #error AppVersion is not defined: build with tools/make_installer.py
#endif
#ifndef AppNumericVersion
  #define AppNumericVersion "0.0.0"
#endif
#ifndef SourceDir
  #error SourceDir is not defined: build with tools/make_installer.py
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif
#ifndef RepoDir
  #define RepoDir "..\.."
#endif

[Setup]
; Fixed for every version, so a newer setup upgrades in place.
AppId={{6E0F3B52-8C2D-4C55-9C1A-3F7A2D9B4E61}
AppName=Aegis Sentinel
AppVersion={#AppVersion}
AppVerName=Aegis Sentinel {#AppVersion}
AppPublisher=Abdelrahman El-Maghraby
AppPublisherURL=https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector
VersionInfoVersion={#AppNumericVersion}
DefaultDirName={autopf}\Aegis Sentinel
DefaultGroupName=Aegis Sentinel
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=aegis-sentinel-{#AppVersion}-windows-x86_64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\hrd-scanner-gui.exe
UninstallDisplayName=Aegis Sentinel
ChangesEnvironment=yes
CloseApplications=yes

[Tasks]
Name: "addtopath"; Description: "Add hrd-scanner to my PATH (command line)"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#RepoDir}\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Aegis Sentinel"; Filename: "{app}\hrd-scanner-gui.exe"
Name: "{autodesktop}\Aegis Sentinel"; Filename: "{app}\hrd-scanner-gui.exe"; Tasks: desktopicon

[Registry]
; The user's own PATH (HKCU), also for an all-users install: no machine-wide change.
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\hrd-scanner-gui.exe"; Description: "Start Aegis Sentinel"; \
  Flags: nowait postinstall skipifsilent

[Code]
function PathHas(const Path, Dir: string): Boolean;
begin
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Path) + ';') > 0;
end;

function NeedsAddPath(Dir: string): Boolean;
var
  Current: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Current) then
    Current := '';
  Result := not PathHas(Current, Dir);
end;

procedure RemoveFromPath(Dir: string);
var
  Current, Rest, Part, Kept: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Current) then
    exit;
  if not PathHas(Current, Dir) then
    exit;
  Rest := Current;
  Kept := '';
  while Length(Rest) > 0 do
  begin
    P := Pos(';', Rest);
    if P = 0 then
    begin
      Part := Rest;
      Rest := '';
    end else begin
      Part := Copy(Rest, 1, P - 1);
      Rest := Copy(Rest, P + 1, Length(Rest));
    end;
    if (Part <> '') and (Uppercase(Part) <> Uppercase(Dir)) then
    begin
      if Kept <> '' then
        Kept := Kept + ';';
      Kept := Kept + Part;
    end;
  end;
  RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Kept);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveFromPath(ExpandConstant('{app}'));
end;
