; Bouncer installer (Inno Setup 6). CI passes /DAppVersion=x.y.z.
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{9C1D2E1B-6F7A-4C55-9B8E-2F1A0B3C4D5E}
AppName=Bouncer
AppVersion={#AppVersion}
AppVerName=Bouncer {#AppVersion}
AppPublisher=qatada16
AppPublisherURL=https://github.com/qatada16/bouncer
AppSupportURL=https://github.com/qatada16/bouncer/issues
DefaultDirName={autopf}\Bouncer
DefaultGroupName=Bouncer
DisableProgramGroupPage=yes
; installs for the current user without an admin prompt; "install for all users" stays available
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
AppMutex=Local\Bouncer.SingleInstance
OutputDir=..\dist
OutputBaseFilename=Bouncer-Setup
SetupIconFile=..\assets\bouncer.ico
UninstallDisplayIcon={app}\Bouncer.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763

[Tasks]
Name: "startup"; Description: "Start Bouncer with Windows, so it's watching before you install anything (recommended)"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "..\publish\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\Bouncer"; Filename: "{app}\Bouncer.exe"
Name: "{autodesktop}\Bouncer"; Filename: "{app}\Bouncer.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Bouncer"; ValueData: """{app}\Bouncer.exe"" --tray"; Tasks: startup; Flags: uninsdeletevalue

[Run]
Filename: "{app}\Bouncer.exe"; Description: "Open Bouncer now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM Bouncer.exe /F"; Flags: runhidden; RunOnceId: "StopBouncer"

[UninstallDelete]
; the browser cache only; settings, findings and quarantine in %LocalAppData%\Bouncer are kept
Type: filesandordirs; Name: "{localappdata}\Bouncer\WebView2"
