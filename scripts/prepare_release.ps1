[CmdletBinding()]
param(
    [switch]$RequireCleanGit,
    [string]$PythonExe,
    [string]$VenvPath = ".venv"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Executable,

        [Parameter(Mandatory = $true)]
        [string[]]$ArgumentList
    )

    Write-Host "+ $Executable $($ArgumentList -join ' ')"
    & $Executable @ArgumentList

    $exitCode = $LASTEXITCODE
    if ($null -eq $exitCode) {
        $exitCode = 0
    }
    if ($exitCode -ne 0) {
        throw "Command failed with exit code $exitCode`: $Executable $($ArgumentList -join ' ')"
    }
}

$venvPython = Join-Path $VenvPath "Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython)) {
    if ($PythonExe) {
        Invoke-Native -Executable $PythonExe -ArgumentList @("-m", "venv", $VenvPath)
    } else {
        try {
            Invoke-Native -Executable "py" -ArgumentList @("-3.13", "-m", "venv", $VenvPath)
        } catch {
            Write-Host "Python 3.13 launcher unavailable. Using python on PATH."
            Invoke-Native -Executable "python" -ArgumentList @("-m", "venv", $VenvPath)
        }
    }
}

$Py = (Resolve-Path -LiteralPath $venvPython).Path
Invoke-Native -Executable $Py -ArgumentList @("--version")

Invoke-Native -Executable $Py -ArgumentList @(
    "-m", "pip", "install", "-e", ".[dev,enterprise,mcp,openai-agents,langgraph]"
)
Invoke-Native -Executable $Py -ArgumentList @("-m", "pip", "check")

$verifyArguments = @("scripts\verify_release.py", "--full")
if ($RequireCleanGit) {
    $verifyArguments += "--require-clean"
}
Invoke-Native -Executable $Py -ArgumentList $verifyArguments

Write-Host ""
Write-Host "Local release checks passed. Review release-output\readiness-junit.xml and SHA256SUMS.txt."

& git rev-parse --is-inside-work-tree *> $null
if ($LASTEXITCODE -eq 0) {
    Invoke-Native -Executable "git" -ArgumentList @("status", "--short", "--branch")
} else {
    Write-Host "Use the existing GitHub repository checkout to prepare a release tag."
}
