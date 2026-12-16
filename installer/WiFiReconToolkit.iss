#ifndef AppVersion
  #define AppVersion "0.4.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\dist\WiFiReconToolkit"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
AppId={{9D75F2C0-5E73-4D53-8A6A-7B1BCA6E42A1}
AppName=WiFi Recon Toolkit
AppVersion={#AppVersion}
AppPublisher=WiFi Recon Toolkit
DefaultDirName={autopf}\WiFi Recon Toolkit
DefaultGroupName=WiFi Recon Toolkit
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename=WiFiReconToolkit-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=admin
UninstallDisplayIcon={app}\WiFiReconToolkit.exe
CloseApplications=yes
RestartApplications=no

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\WiFi Recon Toolkit"; Filename: "{app}\WiFiReconToolkit.exe"
Name: "{autodesktop}\WiFi Recon Toolkit"; Filename: "{app}\WiFiReconToolkit.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Run]
Filename: "{app}\WiFiReconToolkit.exe"; Description: "Launch WiFi Recon Toolkit"; Flags: postinstall nowait skipifsilent
