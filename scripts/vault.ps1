<#
.SYNOPSIS
    Backwards-compatible Windows PowerShell wrapper for scripts/vault.py.
.DESCRIPTION
    Preserves legacy vault.ps1 parameter names (-Query, -TargetCommand, -Email, -ServerUrl)
    while delegating all logic to the cross-platform scripts/vault.py engine.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("setup", "doctor", "install-cli", "status", "unlock", "search", "get-meta", "inject", "lock", "sync", "reset")]
    [string]$Action = "status",

    [Parameter(Position = 1)]
    [string]$Query = "",

    [Parameter(Position = 2)]
    [string]$TargetCommand = "",

    [Parameter()]
    [string]$Email = "",

    [Parameter()]
    [string]$ServerUrl = "",

    [Parameter()]
    [string]$Field = "password",

    [Parameter()]
    [string]$EnvVar = "VAULT_SECRET",

    [Parameter()]
    [string]$Profile = ""
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VaultPy = Join-Path $ScriptDir "vault.py"

$PythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    $PythonCmd = Get-Command python3 -ErrorAction SilentlyContinue
}
if (-not $PythonCmd) {
    throw "Python 3 is required to run vault.py. Please install Python 3."
}

$pyArgs = @($VaultPy)
if ($Profile) { $pyArgs += @("--profile", $Profile) }
$pyArgs += $Action

switch ($Action) {
    "setup" {
        if ($ServerUrl) { $pyArgs += @("--server-url", $ServerUrl) }
        if ($Email) { $pyArgs += @("--email", $Email) }
    }
    "search" {
        if ($Query) { $pyArgs += $Query }
    }
    "get-meta" {
        if (-not $Query) { throw "Target item name or ID (-Query) is required." }
        $pyArgs += $Query
    }
    "inject" {
        if (-not $Query) { throw "Target item name or ID (-Query) is required." }
        if (-not $TargetCommand) { throw "Target command (-TargetCommand) is required." }
        $pyArgs += @($Query, "--field", $Field, "--env-var", $EnvVar, "--cmd", $TargetCommand)
    }
}

& $PythonCmd.Source @pyArgs
exit $LASTEXITCODE
