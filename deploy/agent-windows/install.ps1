<#
.SYNOPSIS
  Installs the airgap-secops agent on this Windows host as the airgap-agent service.

.DESCRIPTION
  Copies airgap-agent.exe to C:\Program Files\airgap-agent, writes the agent
  configuration to C:\ProgramData\airgap-agent (limited to SYSTEM and
  Administrators before anything secret is written), and installs and starts
  the service. The enrollment token is read from a prompt that does not echo,
  so it is not on any command line: Security 4688 and Sysmon 1 record those.

  Run in an elevated PowerShell (Run as Administrator). The Endpoints page of
  the SOC has a one-line version of this that downloads the agent from the
  server and checks its SHA-256 first.

.PARAMETER Exe
  The airgap-agent.exe to install.

.PARAMETER ServerUrl
  The SOC server, https://host:port.

.PARAMETER CaFile
  The PEM certificate the server's TLS certificate chains to, when it is a
  private CA. The agent then trusts only that certificate for the SOC.

.PARAMETER Sha256
  The SHA-256 the Endpoints page shows for the agent. When given, the copy is
  refused unless the file matches.

.PARAMETER Config
  An agent.toml to install instead of writing one (see agent.toml beside this
  script). ServerUrl and CaFile are then not used.

.EXAMPLE
  .\install.ps1 -Exe .\airgap-agent.exe -ServerUrl https://secops.example:8443 -CaFile .\ca.pem
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Exe,
  [string] $ServerUrl,
  [string] $CaFile,
  [string] $Sha256,
  [string] $Config
)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this in an elevated PowerShell (Run as Administrator).'
}
if (-not $Config -and -not $ServerUrl) { throw 'Give -ServerUrl, or -Config with a prepared agent.toml.' }
if ($ServerUrl -and $ServerUrl -notmatch '^https://') { throw 'The server URL must be https://; the agent refuses anything else.' }

$Exe = (Resolve-Path $Exe).Path
if ($Sha256) {
  $have = (Get-FileHash $Exe -Algorithm SHA256).Hash
  if ($have -ne $Sha256) { throw "$Exe has SHA-256 $have, not $Sha256." }
}

$bin = Join-Path $env:ProgramFiles 'airgap-agent'
$data = Join-Path $env:ProgramData 'airgap-agent'
$cfg = Join-Path $data 'agent.toml'
New-Item -ItemType Directory -Force $bin | Out-Null

# A running service holds the old binary open; stop it before the copy.
$svc = Get-Service -Name 'airgap-agent' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') { Stop-Service -Name 'airgap-agent' -Force }
Copy-Item $Exe (Join-Path $bin 'airgap-agent.exe') -Force
$agent = Join-Path $bin 'airgap-agent.exe'

if ($Config) {
  New-Item -ItemType Directory -Force $data | Out-Null
  Copy-Item (Resolve-Path $Config).Path $cfg -Force
  if ($CaFile) { Copy-Item (Resolve-Path $CaFile).Path (Join-Path $data 'ca.pem') -Force }
  $token = Read-Host 'Enrollment token (Enter to keep an existing identity)' -AsSecureString
  $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($token))
  # install restricts the folder first, then this writes the token into it.
  & $agent --config $cfg install
  if ($LASTEXITCODE -ne 0) { throw "airgap-agent install failed ($LASTEXITCODE)." }
  if ($plain) {
    Set-Content -Path (Join-Path $data 'enroll.token') -Value $plain -NoNewline -Encoding ascii
    Restart-Service -Name 'airgap-agent'
  }
} elseif (Test-Path $cfg) {
  Write-Host "$cfg exists; keeping it and the agent's identity."
  & $agent --config $cfg install
  if ($LASTEXITCODE -ne 0) { throw "airgap-agent install failed ($LASTEXITCODE)." }
} else {
  $token = Read-Host 'Enrollment token' -AsSecureString
  $env:AIRGAP_ENROLL_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($token))
  try {
    $argv = @('--config', $cfg, 'install', '--server-url', $ServerUrl)
    if ($CaFile) { $argv += @('--ca-file', (Resolve-Path $CaFile).Path) }
    & $agent @argv
    if ($LASTEXITCODE -ne 0) { throw "airgap-agent install failed ($LASTEXITCODE)." }
  } finally {
    Remove-Item Env:AIRGAP_ENROLL_TOKEN -ErrorAction SilentlyContinue
  }
}

& $agent --config $cfg check
Get-Service -Name 'airgap-agent' | Format-Table Name, Status, StartType -AutoSize
Write-Host "Logs: $data\state\agent.log. The host appears under Endpoints after its first heartbeat."
