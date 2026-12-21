; FerrumFS Windows Installer Script (Inno Setup 6)
; Build with: ISCC.exe installer\FerrumFS.iss

#define MyAppName "FerrumFS"
#define MyAppVersion "1.0.3"
#define MyAppPublisher "R.Trunk"
#define MyAppURL "https://github.com/RayTrunk/FerrumFS"
#define MyAppExeName "ferrumfs.exe"

[Setup]
AppId={{8F6E3D72-4B9A-4E1C-9D5F-2C1B8A7E3F10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} V.{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
LicenseFile=..\LICENSE
SetupIconFile=..\assets\ferrumfs.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
OutputDir=..\dist
OutputBaseFilename=FerrumFS-{#MyAppVersion}-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "german"; MessagesFile: "compiler:Languages\German.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\ferrumfs.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\ferrumterm.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\ferrumfs-server.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\ferrumfs-server.example.toml"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\FerrumTerm"; Filename: "{app}\ferrumterm.exe"; IconFilename: "{app}\ferrumterm.exe"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
