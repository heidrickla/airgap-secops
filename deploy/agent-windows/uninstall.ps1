<#
.SYNOPSIS
  Removes the airgap-secops agent service from this Windows host.

.DESCRIPTION
  Stops and deletes the airgap-agent service, removes any isolation firewall
  rules it left in place (so the host is never left cut off), and deletes
  C:\Program Files\airgap-agent.

  C:\ProgramData\airgap-agent (configuration, identity, event buffer,
  bookmarks and quarantined files) is kept unless -Purge is given. Purging
  deletes quarantined files for good; restore any you need first.

.PARAMETER Purge
  Also delete C:\ProgramData\airgap-agent. The agent then has to enroll again
  with a new token, and its quarantine is gone.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([switch] $Purge)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this in an elevated PowerShell (Run as Administrator).'
}

$bin = Join-Path $env:ProgramFiles 'airgap-agent'
$data = Join-Path $env:ProgramData 'airgap-agent'
$agent = Join-Path $bin 'airgap-agent.exe'

if (Test-Path $agent) {
  # uninstall stops the service, deletes it and lifts isolation.
  & $agent --config (Join-Path $data 'agent.toml') uninstall
  if ($LASTEXITCODE -ne 0) { throw "airgap-agent uninstall failed ($LASTEXITCODE)." }
} else {
  Write-Warning "$agent is missing; removing the service and firewall rules directly."
  if (Get-Service -Name 'airgap-agent' -ErrorAction SilentlyContinue) {
    Stop-Service -Name 'airgap-agent' -Force -ErrorAction SilentlyContinue
    & sc.exe delete airgap-agent | Out-Null
  }
  for ($n = 1; $n -le 12; $n++) {
    & netsh.exe advfirewall firewall delete rule name="airgap-agent isolation $n" | Out-Null
  }
}

Remove-Item -Recurse -Force $bin -ErrorAction SilentlyContinue

if ($Purge -and (Test-Path $data)) {
  if ($PSCmdlet.ShouldProcess($data, 'Delete the agent configuration, identity, buffer and quarantine')) {
    Remove-Item -Recurse -Force $data
    Write-Host "Deleted $data."
  }
} elseif (Test-Path $data) {
  Write-Host "Kept $data (configuration, identity, quarantine). Run with -Purge to delete it."
}
Write-Host 'The agent is removed. Revoke it under Endpoints if this host will not come back.'
