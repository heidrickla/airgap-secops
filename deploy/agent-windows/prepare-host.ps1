<#
.SYNOPSIS
  Turns on the Windows logging the airgap-secops agent reads: the advanced
  audit policy, command lines in process events, PowerShell script block and
  module logging, larger logs, and optionally Sysmon.

.DESCRIPTION
  An administrator runs this once per host (or applies the same settings by
  Group Policy; each setting below names its GPO path). Nothing here is run
  by the agent. Every change goes through ShouldProcess, so -WhatIf lists
  them without changing anything.

  Audit subcategories are set by GUID, so the script works on any display
  language. Settings it turns on:

    Process Creation and Termination        4688 (with command line), 4689
    Logon, Logoff, Special Logon, Other     4624, 4625, 4634, 4647, 4648, 4672
    Account Lockout                         4740
    User Account Management                 4720, 4722-4726, 4738
    Security Group Management               4727-4737, 4754-4758
    Audit Policy Change                     4719
    Security System Extension               4697 (service installed)
    Other Object Access Events              4698-4702 (scheduled tasks)
    Credential Validation                   4776

  Sysmon is not shipped here. Download Sysmon from Microsoft Sysinternals
  (its own licence) and pick a configuration; two maintained ones are:

    SwiftOnSecurity/sysmon-config           MIT licence, one sysmonconfig-export.xml
    olafhartong/sysmon-modular              MIT licence, prebuilt sysmonconfig.xml

  Neither is vendored in this repository; bring the file you chose.

.PARAMETER SysmonExe
  Path to Sysmon64.exe (or Sysmon.exe). With -SysmonConfig, installs Sysmon,
  or updates the configuration when it is already installed.

.PARAMETER SysmonConfig
  The Sysmon configuration XML.

.PARAMETER AcceptSysmonEula
  Passes -accepteula to Sysmon. Without it Sysmon asks for the licence itself.

.PARAMETER SecurityLogMB
  Maximum size of the Security log, in MB (default 1024). The agent reads
  events as they arrive, but a larger log covers longer outages.

.PARAMETER DnsClient
  Also enable the Microsoft-Windows-DNS-Client/Operational log (off by
  default on Windows; the agent collects it when it is on).

.EXAMPLE
  .\prepare-host.ps1 -WhatIf
.EXAMPLE
  .\prepare-host.ps1 -DnsClient -SysmonExe .\Sysmon64.exe -SysmonConfig .\sysmonconfig-export.xml -AcceptSysmonEula
#>
[CmdletBinding(SupportsShouldProcess)]
param(
  [string] $SysmonExe,
  [string] $SysmonConfig,
  [switch] $AcceptSysmonEula,
  [ValidateRange(64, 16384)] [int] $SecurityLogMB = 1024,
  [switch] $DnsClient
)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this in an elevated PowerShell (Run as Administrator).'
}

function Set-Reg([string] $Path, [string] $Name, $Value, [string] $Type = 'DWord') {
  if ($PSCmdlet.ShouldProcess("$Path\$Name", "set to $Value")) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
  }
}

# Advanced audit policy overrides the legacy categories.
# GPO: Security Options > Audit: Force audit policy subcategory settings.
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1

# GPO: Advanced Audit Policy Configuration, the subcategories below.
$subcategories = [ordered]@{
  'Process Creation'           = '{0CCE922B-69AE-11D9-BED3-505054503030}'
  'Process Termination'        = '{0CCE922C-69AE-11D9-BED3-505054503030}'
  'Logon'                      = '{0CCE9215-69AE-11D9-BED3-505054503030}'
  'Logoff'                     = '{0CCE9216-69AE-11D9-BED3-505054503030}'
  'Account Lockout'            = '{0CCE9217-69AE-11D9-BED3-505054503030}'
  'Special Logon'              = '{0CCE921B-69AE-11D9-BED3-505054503030}'
  'Other Logon/Logoff Events'  = '{0CCE921C-69AE-11D9-BED3-505054503030}'
  'User Account Management'    = '{0CCE9235-69AE-11D9-BED3-505054503030}'
  'Security Group Management'  = '{0CCE9237-69AE-11D9-BED3-505054503030}'
  'Audit Policy Change'        = '{0CCE922F-69AE-11D9-BED3-505054503030}'
  'Security System Extension'  = '{0CCE9211-69AE-11D9-BED3-505054503030}'
  'Other Object Access Events' = '{0CCE9227-69AE-11D9-BED3-505054503030}'
  'Credential Validation'      = '{0CCE923F-69AE-11D9-BED3-505054503030}'
}
foreach ($name in $subcategories.Keys) {
  if ($PSCmdlet.ShouldProcess("audit subcategory $name", 'success and failure')) {
    & auditpol.exe /set /subcategory:"$($subcategories[$name])" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $name ($LASTEXITCODE)." }
  }
}

# Command lines in 4688.
# GPO: System > Audit Process Creation > Include command line in process creation events.
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1

# PowerShell 4104 (script blocks) and 4103 (modules).
# GPO: Windows Components > Windows PowerShell > Turn on Script Block Logging / Module Logging.
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'

# Log sizes. GPO: Windows Components > Event Log Service > Security > Maximum log size.
if ($PSCmdlet.ShouldProcess('Security log', "maximum size $SecurityLogMB MB")) {
  & wevtutil.exe sl Security /ms:$([int64]$SecurityLogMB * 1MB) | Out-Null
}
if ($PSCmdlet.ShouldProcess('Microsoft-Windows-PowerShell/Operational log', 'maximum size 256 MB')) {
  & wevtutil.exe sl Microsoft-Windows-PowerShell/Operational /ms:$(256MB) | Out-Null
}
if ($DnsClient -and $PSCmdlet.ShouldProcess('Microsoft-Windows-DNS-Client/Operational log', 'enable')) {
  & wevtutil.exe sl Microsoft-Windows-DNS-Client/Operational /e:true | Out-Null
}

# Sysmon, when the admin brought it.
if ($SysmonExe -or $SysmonConfig) {
  if (-not ($SysmonExe -and $SysmonConfig)) { throw 'Give both -SysmonExe and -SysmonConfig.' }
  $exe = (Resolve-Path $SysmonExe).Path
  $xml = (Resolve-Path $SysmonConfig).Path
  $eula = @(); if ($AcceptSysmonEula) { $eula = @('-accepteula') }
  $installed = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($installed) {
    if ($PSCmdlet.ShouldProcess("Sysmon ($($installed.Name))", "load configuration $xml")) {
      & $exe @eula -c $xml
      if ($LASTEXITCODE -ne 0) { throw "Sysmon -c failed ($LASTEXITCODE)." }
    }
  } elseif ($PSCmdlet.ShouldProcess('Sysmon', "install with configuration $xml")) {
    & $exe @eula -i $xml
    if ($LASTEXITCODE -ne 0) { throw "Sysmon -i failed ($LASTEXITCODE)." }
  }
}

Write-Host 'Audit policy now:'
& auditpol.exe /get /category:* | Select-String -Pattern 'Process Creation|Logon|Account Management|Policy Change|System Extension|Other Object Access|Credential Validation'
Write-Host 'Run "airgap-agent.exe check" to see which channels the agent will collect.'
