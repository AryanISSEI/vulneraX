[Setup]
AppName=VulneraX
AppVersion=2.3.1
AppPublisher=VulneraX Security
AppPublisherURL=https://github.com/AryanISSEI/vulneraX
DefaultDirName={autopf}\VulneraX
DefaultGroupName=VulneraX
DisableProgramGroupPage=yes
; Portable relative paths (resolved from this script's directory)
OutputDir=dist
OutputBaseFilename=VulneraX_Setup
SetupIconFile=vulnerax.ico
UninstallDisplayIcon={app}\VulneraX.exe
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
VersionInfoVersion=2.3.1.0
VersionInfoCompany=VulneraX Security
VersionInfoDescription=VulneraX Desktop Security Assessment Platform
VersionInfoProductVersion=2.3.1

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "dist\VulneraX\VulneraX.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\VulneraX\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\VulneraX"; Filename: "{app}\VulneraX.exe"; IconFilename: "{app}\VulneraX.exe"
Name: "{autodesktop}\VulneraX"; Filename: "{app}\VulneraX.exe"; IconFilename: "{app}\VulneraX.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\VulneraX.exe"; Description: "{cm:LaunchProgram,VulneraX}"; Flags: nowait postinstall skipifsilent
