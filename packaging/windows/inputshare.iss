#ifndef ProductVersion
  #define ProductVersion "0.1.0"
#endif
#ifndef TargetArch
  #define TargetArch "x64"
#endif

[Setup]
AppId={{49C5DB5A-504E-4AB1-9ADB-988252443196}
AppName=InputShare
AppVersion={#ProductVersion}
AppPublisher=InputShare
DefaultDirName={localappdata}\Programs\InputShare
DefaultGroupName=InputShare
PrivilegesRequired=lowest
#if TargetArch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
SourceDir=..\..
OutputDir={#DistDir}
OutputBaseFilename=InputShare-{#ProductVersion}-{#TargetArch}-setup
LicenseFile=LICENSE
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
ChangesEnvironment=yes
UninstallDisplayIcon={app}\inputshare-desktop.exe

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
Name: "startup"; Description: "Start the background agent when I sign in"; Flags: unchecked
Name: "path"; Description: "Add command-line tools to my user PATH"

[Files]
Source: "{#BuildDir}\inputshare.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\inputshare-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\inputshare-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\inputshare-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}\licenses"
Source: "assets\fonts\OFL.txt"; DestDir: "{app}\licenses"; DestName: "Inter"
Source: "assets\icons\LICENSE"; DestDir: "{app}\licenses"; DestName: "Lucide"

[Icons]
Name: "{group}\InputShare"; Filename: "{app}\inputshare-desktop.exe"
Name: "{autodesktop}\InputShare"; Filename: "{app}\inputshare-desktop.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "InputShare"; ValueData: """{app}\inputshare-agent.exe"" --stay"; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{app}\inputshare-desktop.exe"; Description: "Open InputShare"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\inputshare.exe"; Parameters: "quit"; Flags: runhidden waituntilterminated; RunOnceId: "StopSharing"

[Code]
function WithoutAppPath(Value: String; var Found: Boolean): String;
var
  Part: String;
  Cut: Integer;
begin
  Result := '';
  Found := False;
  while Value <> '' do begin
    Cut := Pos(';', Value);
    if Cut = 0 then Cut := Length(Value) + 1;
    Part := Copy(Value, 1, Cut - 1);
    Delete(Value, 1, Cut);
    if CompareText(RemoveBackslashUnlessRoot(Trim(Part)), ExpandConstant('{app}')) = 0 then
      Found := True
    else begin
      if Result <> '' then Result := Result + ';';
      Result := Result + Part;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Value, Unused: String;
  Found: Boolean;
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('path') then begin
    RegQueryStringValue(HKCU, 'Environment', 'Path', Value);
    Unused := WithoutAppPath(Value, Found);
    if not Found then begin
      if Value <> '' then Value := Value + ';';
      if RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Value + ExpandConstant('{app}')) then
        RegWriteDWordValue(HKCU, 'Software\InputShare\Installer', 'AddedPath', 1);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Value: String;
  Added: Cardinal;
  Found: Boolean;
begin
  if (CurUninstallStep = usPostUninstall) and
     RegQueryDWordValue(HKCU, 'Software\InputShare\Installer', 'AddedPath', Added) and
     (Added = 1) then begin
    if RegQueryStringValue(HKCU, 'Environment', 'Path', Value) then begin
      Value := WithoutAppPath(Value, Found);
      if Found then RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Value);
    end;
    RegDeleteValue(HKCU, 'Software\InputShare\Installer', 'AddedPath');
    RegDeleteKeyIfEmpty(HKCU, 'Software\InputShare\Installer');
    RegDeleteKeyIfEmpty(HKCU, 'Software\InputShare');
  end;
end;
