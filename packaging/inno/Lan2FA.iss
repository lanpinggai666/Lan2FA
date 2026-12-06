; Lan2FA Windows 11 Fluent 2FA Authenticator - Inno Setup 6 Installer Script

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#ifndef VersionInfoVer
  #define VersionInfoVer "1.0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\dist\unpackaged"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif
#ifndef OutputBaseName
  #define OutputBaseName "Lan2FA-Setup-" + AppVersion + "-x64"
#endif

[Setup]
AppId={{7E4B6C2A-8F3D-4D5A-9B1E-2FA8C4E91024}
AppName=Lan2FA
AppVersion={#AppVersion}
AppVerName=Lan2FA {#AppVersion}
VersionInfoVersion={#VersionInfoVer}
AppPublisher=Lanpinggai
AppPublisherURL=https://2fa.lanpinggai.top
AppSupportURL=https://github.com/lanpinggai666/Lan2FA/issues
AppUpdatesURL=https://github.com/lanpinggai666/Lan2FA/releases
DefaultDirName={autopf}\Lan2FA
DefaultGroupName=Lan2FA
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
SetupIconFile=..\..\Lan2FA\Assets\app.ico
UninstallDisplayIcon={app}\Lan2FA.exe
UninstallDisplayName=Lan2FA {#AppVersion}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=yes
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseName}

[Languages]
#ifexist "ChineseSimplified.isl"
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"
#elifexist "compiler:Languages\ChineseSimplified.isl"
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Lan2FA"; Filename: "{app}\Lan2FA.exe"; IconFilename: "{app}\Assets\app.ico"
Name: "{group}\{cm:UninstallProgram,Lan2FA}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Lan2FA"; Filename: "{app}\Lan2FA.exe"; IconFilename: "{app}\Assets\app.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\Lan2FA.exe"; Description: "{cm:LaunchProgram,Lan2FA}"; Flags: nowait postinstall skipifsilent
