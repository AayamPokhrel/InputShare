#ifndef ProductVersion
  #define ProductVersion "0.2.3"
#endif
#ifndef TargetArch
  #define TargetArch "x64"
#endif
#ifndef DriverDir
  #define DriverDir "target\windows\driver\x64"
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
SetupIconFile=assets\inputshare.ico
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
Name: "driver"; Description: "Install Windows input capture filter driver (allows sharing Windows keyboards and mice; requires administrator approval and reboot)"

[Files]
Source: "{#BuildDir}\inputshare.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\inputshare-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\inputshare-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\inputshare-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}\licenses"
Source: "assets\fonts\OFL.txt"; DestDir: "{app}\licenses"; DestName: "Overpass"
Source: "assets\icons\LICENSE"; DestDir: "{app}\licenses"; DestName: "Lucide"
Source: "{#DriverDir}\inputshare_filter.sys"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "{#DriverDir}\inputshare_filter.inf"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "{#DriverDir}\inputshare_filter.cat"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "{#DriverDir}\InputShareTest.cer"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "{#DriverDir}\install.ps1"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "{#DriverDir}\uninstall.ps1"; DestDir: "{app}\driver"; Flags: ignoreversion

[Icons]
Name: "{group}\InputShare"; Filename: "{app}\inputshare-desktop.exe"
Name: "{autodesktop}\InputShare"; Filename: "{app}\inputshare-desktop.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "InputShare"; ValueData: """{app}\inputshare-agent.exe"" --stay"; Flags: uninsdeletevalue; Tasks: startup
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "InputShare"; Flags: deletevalue; Tasks: not startup; Check: InstalledStartup

[Run]
Filename: "{app}\inputshare-desktop.exe"; Description: "Open InputShare"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\inputshare.exe"; Parameters: "quit"; Flags: runhidden waituntilterminated; RunOnceId: "StopSharing"

[Code]
function InstalledStartup: Boolean;
var
  Value: String;
begin
  Result := RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'InputShare', Value)
    and (CompareText(Value, ExpandConstant('"{app}\inputshare-agent.exe" --stay')) = 0);
end;

function WithoutAppPath(Value: String; var Found: Boolean): String;
var
  Part: String;
  Cut: Integer;
  First: Boolean;
begin
  Result := '';
  Found := False;
  First := True;
  Value := Value + ';';
  while Value <> '' do begin
    Cut := Pos(';', Value);
    Part := Copy(Value, 1, Cut - 1);
    Delete(Value, 1, Cut);
    if CompareText(RemoveBackslashUnlessRoot(RemoveQuotes(Trim(Part))), ExpandConstant('{app}')) = 0 then
      Found := True
    else begin
      if not First then Result := Result + ';';
      Result := Result + Part;
      First := False;
    end;
  end;
end;

procedure RemoveInstalledPath;
var
  Value: String;
  Added: Cardinal;
  Found: Boolean;
begin
  if not RegQueryDWordValue(HKCU, 'Software\InputShare\Installer', 'AddedPath', Added) then Exit;
  if RegQueryStringValue(HKCU, 'Environment', 'Path', Value) then begin
    Value := WithoutAppPath(Value, Found);
    if Found then begin
      if (Added = 2) and (Value = '') then
        RegDeleteValue(HKCU, 'Environment', 'Path')
      else
        RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Value);
    end;
  end;
  RegDeleteValue(HKCU, 'Software\InputShare\Installer', 'AddedPath');
  RegDeleteKeyIfEmpty(HKCU, 'Software\InputShare\Installer');
  RegDeleteKeyIfEmpty(HKCU, 'Software\InputShare');
end;

procedure InstallFilterDriver;
var
  ErrorCode: Integer;
  StartOpts, Msg, Detail: String;
  Launched: Boolean;
begin
  if not FileExists(ExpandConstant('{app}\driver\install.ps1')) then Exit;
  Launched := ShellExec('runas',
    ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    ExpandConstant('-NoProfile -ExecutionPolicy Bypass -File "{app}\driver\install.ps1"'),
    ExpandConstant('{app}\driver'), SW_HIDE, ewWaitUntilTerminated, ErrorCode);
  if not Launched or (ErrorCode <> 0) then begin
    if not WizardSilent() then begin
      if not Launched then
        Detail := SysErrorMessage(ErrorCode) + ' (' + IntToStr(ErrorCode) + ')'
      else
        Detail := 'exit code ' + IntToStr(ErrorCode);
      MsgBox(
        'InputShare was installed, but the filter driver installation did not complete: ' + Detail + '. ' +
        'You can install it later by running "' + ExpandConstant('{app}\driver\install.ps1') + '" as Administrator.',
        mbInformation, MB_OK);
    end;
    Exit;
  end;

  Msg := 'The InputShare filter driver was installed. Reboot Windows to activate keyboard and mouse sharing.';
  if FileExists(ExpandConstant('{app}\driver\InputShareTest.cer')) then begin
    if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control', 'SystemStartOptions', StartOpts) then
      StartOpts := '';
    if Pos('TESTSIGNING', Uppercase(StartOpts)) = 0 then
      Msg := Msg + #13#10#13#10 +
        'Note: This driver is test-signed. Unless Test Signing is already enabled for the next boot, ' +
        'run "bcdedit /set testsigning on" in an elevated Command Prompt (with Secure Boot off) before rebooting so Windows can load inputshare_filter.sys.';
  end;
  if not WizardSilent() then
    MsgBox(Msg, mbInformation, MB_OK);
end;

procedure UninstallFilterDriver;
var
  ErrorCode: Integer;
begin
  if not FileExists(ExpandConstant('{app}\driver\uninstall.ps1')) then Exit;
  if not RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\inputshare_filter') then Exit;
  ShellExec('runas',
    ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    ExpandConstant('-NoProfile -ExecutionPolicy Bypass -File "{app}\driver\uninstall.ps1"'),
    ExpandConstant('{app}\driver'), SW_HIDE, ewWaitUntilTerminated, ErrorCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Value, Unused: String;
  Added: Cardinal;
  Found: Boolean;
begin
  if CurStep <> ssPostInstall then Exit;
  if WizardIsTaskSelected('path') then begin
    Added := 1;
    if not RegQueryStringValue(HKCU, 'Environment', 'Path', Value) then begin
      if RegValueExists(HKCU, 'Environment', 'Path') then Exit;
      Added := 2;
    end;
    Unused := WithoutAppPath(Value, Found);
    if not Found then begin
      if Value <> '' then Value := Value + ';';
      if RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Value + ExpandConstant('{app}')) then
        RegWriteDWordValue(HKCU, 'Software\InputShare\Installer', 'AddedPath', Added);
    end;
  end else
    RemoveInstalledPath;
  if WizardIsTaskSelected('driver') then InstallFilterDriver;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then UninstallFilterDriver;
  if CurUninstallStep = usPostUninstall then RemoveInstalledPath;
end;
