; SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
; SPDX-License-Identifier: GPL-3.0-or-later
;
; Inno Setup script for DPIBreak. build.ps1 compiles it with AppVersion
; and AppURL from Cargo.toml, DistDir, the unpacked release directory it
; creates, and TrayExe, the dpibreak-tray.exe it builds. dpibreak-tray
; sets up the service.

#ifndef AppVersion
  #error Define AppVersion, e.g. /DAppVersion=0.7.0
#endif
#ifndef AppURL
  #error Define AppURL, e.g. /DAppURL=https://github.com/dilluti0n/dpibreak
#endif
#ifndef DistDir
  #error Define DistDir, e.g. /DDistDir=..\dist\dpibreak-0.7.0
#endif
#ifndef TrayExe
  #error Define TrayExe, e.g. /DTrayExe=..\target\release\dpibreak-tray.exe
#endif

#define ServName "dpibreak"
#define TrayName "dpibreak-tray.exe"
#define RunKey "Software\Microsoft\Windows\CurrentVersion\Run"

[Setup]
; Never change AppId: winget and upgrades find the installed copy by it.
AppId={{934D8F13-FFB0-44F5-BB7D-8C0D492B5C19}
AppName=DPIBreak
AppVersion={#AppVersion}
AppPublisher=Dilluti0n
AppPublisherURL={#AppURL}
DefaultDirName={autopf}\DPIBreak
DisableDirPage=yes
DefaultGroupName=DPIBreak
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=myicon.ico
UninstallDisplayIcon={app}\dpibreak.exe
OutputDir=..\dist
OutputBaseFilename=dpibreak-{#AppVersion}-x86_64-pc-windows-msvc-setup
Compression=lzma2
SolidCompression=yes
; For the PATH, so that new shells find dpibreak.exe.
ChangesEnvironment=yes

[Files]
Source: "{#DistDir}\dpibreak.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\WinDivert.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\WinDivert64.sys"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#TrayExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\README.md"; DestDir: "{app}"
Source: "{#DistDir}\CHANGELOG.md"; DestDir: "{app}"
Source: "{#DistDir}\COPYING.txt"; DestDir: "{app}"

[Icons]
Name: "{group}\DPIBreak"; Filename: "{app}\{#TrayName}"

[Registry]
Root: HKLM; Subkey: "{#RunKey}"; ValueType: string; ValueName: "DPIBreak"; \
    ValueData: """{app}\{#TrayName}"""; Flags: uninsdeletevalue
; dpibreak-tray keeps the options of the service here.
Root: HKLM; Subkey: "Software\DPIBreak"; Flags: uninsdeletekey

[UninstallDelete]
; Made by the update of dpibreak-tray.
Type: filesandordirs; Name: "{app}\update"

[Run]
; Start again the service that PrepareToInstall stopped.
Filename: "{sys}\net.exe"; Parameters: "start {#ServName}"; Flags: runhidden; \
    Check: ServIsOurs
; Not postinstall, so that a silent install starts it too.
Filename: "{app}\{#TrayName}"; Flags: nowait runasoriginaluser

[Code]
procedure RunHidden(const Exe, Params: String);
var
  RC: Integer;
begin
  Exec(ExpandConstant('{sys}\' + Exe), Params, '', SW_HIDE, ewWaitUntilTerminated, RC);
end;

{ service_install.bat of a portable copy makes a service of the same
  name that runs another dpibreak.exe. Leave such one alone. }
function ServIsOurs: Boolean;
var
  ImagePath: String;
begin
  Result := RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Services\{#ServName}',
                                'ImagePath', ImagePath) and
            (Pos(Lowercase(ExpandConstant('"{app}\dpibreak.exe"')),
                 Lowercase(ImagePath)) = 1);
end;

{ Close dpibreak-tray in every session. taskkill without /F closes
  its window, which takes the icon away, but only in this session;
  /F ends the rest. }
procedure CloseTray;
begin
  RunHidden('taskkill.exe', '/IM {#TrayName}');
  Sleep(500);
  RunHidden('taskkill.exe', '/F /IM {#TrayName}');
end;

{ Stop our service and unload WinDivert so the files can be replaced.
  net stop waits for the service to stop; sc stop does not.

  Our service is kept, so that options added to it survive an upgrade,
  and started again; see the Run section. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  CloseTray;
  if ServIsOurs then
    RunHidden('net.exe', 'stop {#ServName}');
  RunHidden('net.exe', 'stop windivert');
  Result := '';
end;

const
  EnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

{ Position of our entry in ';' + Paths + ';', or 0 if none. }
function PathPos(const Paths: String): Integer;
begin
  Result := Pos(';' + Uppercase(ExpandConstant('{app}')) + ';',
                ';' + Uppercase(Paths) + ';');
end;

{ The PATH is read and written unexpanded, so that entries such as
  %SystemRoot% stay as they are. Uninstalling leaves the entry, as it
  may be the user's own; a missing directory there does no harm. }
procedure AddToPath;
var
  Paths: String;
begin
  if not RegQueryStringValue(HKLM, EnvKey, 'Path', Paths) then
    Paths := '';
  if PathPos(Paths) > 0 then
    exit;
  if (Paths <> '') and (Paths[Length(Paths)] <> ';') then
    Paths := Paths + ';';
  RegWriteExpandStringValue(HKLM, EnvKey, 'Path', Paths + ExpandConstant('{app}'));
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    AddToPath;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep <> usUninstall then
    exit;
  CloseTray;
  if ServIsOurs then begin
    RunHidden('net.exe', 'stop {#ServName}');
    RunHidden('sc.exe', 'delete {#ServName}');
  end;
  RunHidden('net.exe', 'stop windivert');
end;
