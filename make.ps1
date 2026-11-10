<#
.SYNOPSIS
  Windows task runner mirroring the Makefile targets.
.EXAMPLE
  .\make.ps1 setup
  .\make.ps1 lint typecheck test
  .\make.ps1 inspect-example -Example sqlite
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Targets = @('help'),
    # For inspect-example: weather, sqlite or file (named only: -Example sqlite)
    [string]$Example = 'weather'
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$Bin = Join-Path $PSScriptRoot '.venv\Scripts'
$Py  = Join-Path $Bin 'python.exe'

# Keep every download cache inside the project.
$env:PIP_CACHE_DIR        = Join-Path $PSScriptRoot '.cache\pip'
$env:UV_CACHE_DIR         = Join-Path $PSScriptRoot '.cache\uv'
$env:npm_config_cache     = Join-Path $PSScriptRoot '.cache\npm'
$env:FASTEMBED_CACHE_PATH = Join-Path $PSScriptRoot '.cache\models'
$env:PRE_COMMIT_HOME      = Join-Path $PSScriptRoot '.cache\pre-commit'

function Invoke-Step([string]$Exe, [string[]]$ArgList) {
    Write-Host "> $Exe $($ArgList -join ' ')" -ForegroundColor DarkGray
    & $Exe @ArgList
    if ($LASTEXITCODE -ne 0) { throw "'$Exe' failed with exit code $LASTEXITCODE" }
}

$tasks = [ordered]@{
    help      = { Write-Host "Targets: $($tasks.Keys -join ', ')" }
    venv      = { if (-not (Test-Path $Py)) { Invoke-Step 'python' @('-m', 'venv', '.venv') } }
    deps      = {
        & $tasks.venv
        Invoke-Step $Py @('-m', 'pip', 'install', '--require-hashes', '-r', 'requirements.lock')
        Invoke-Step $Py @('-m', 'pip', 'install', '--no-deps', '-e', '.')
    }
    node      = { Invoke-Step 'npm' @('ci') }
    hooks     = { Invoke-Step "$Bin\pre-commit.exe" @('install') }
    models    = {
        Invoke-Step $Py @('scripts\download_models.py', 'BAAI/bge-base-en-v1.5', 'BAAI/bge-small-en-v1.5')
    }
    setup     = { & $tasks.deps; & $tasks.node; & $tasks.hooks; & $tasks.models }
    lock      = {
        Invoke-Step "$Bin\uv.exe" @('pip', 'compile', 'pyproject.toml', '--extra', 'dev',
            '--universal', '--python-version', '3.11', '--generate-hashes',
            '--no-emit-package', 'mcp-gateway', '-o', 'requirements.lock')
    }
    lint      = {
        Invoke-Step "$Bin\ruff.exe" @('check', '.')
        Invoke-Step "$Bin\ruff.exe" @('format', '--check', '.')
    }
    format    = {
        Invoke-Step "$Bin\ruff.exe" @('check', '--fix', '.')
        Invoke-Step "$Bin\ruff.exe" @('format', '.')
    }
    typecheck = { Invoke-Step "$Bin\mypy.exe" @() }
    test      = { Invoke-Step "$Bin\pytest.exe" @() }
    coverage  = {
        Invoke-Step "$Bin\pytest.exe" @('--cov', '--cov-report=term')
        Invoke-Step "$Bin\coverage.exe" @('report', '--include=*/mcp_gateway/policy/*,*/mcp_gateway/server.py', '--fail-under=85')
    }
    check     = { & $tasks.lint; & $tasks.typecheck; & $tasks.test }
    'audit-deps'  = {
        Invoke-Step "$Bin\pip-audit.exe" @('--strict', '--require-hashes', '--disable-pip', '--cache-dir', '.cache/pip-audit', '-r', 'requirements.lock')
    }
    'eval-search' = { Invoke-Step $Py @('evals\search_eval.py', '--out', 'docs\search-eval.md') }
    docker    = { Invoke-Step 'docker' @('build', '-t', 'mcp-gateway:latest', '.') }
    run       = { Invoke-Step $Py @('-m', 'mcp_gateway') }
    'check-config' = { Invoke-Step $Py @('-m', 'mcp_gateway', '--check') }
    'list-tools'   = { Invoke-Step $Py @('-m', 'mcp_gateway', '--list-tools') }
    inspect   = { Invoke-Step 'npx' @('--no-install', 'mcp-inspector', $Py, '-m', 'mcp_gateway') }
    'inspect-example' = {
        Invoke-Step 'npx' @('--no-install', 'mcp-inspector', $Py, "examples\$($Example)_server.py")
    }
    clean     = {
        '.mypy_cache', '.ruff_cache', '.pytest_cache', 'build', 'dist' |
            Where-Object { Test-Path $_ } | Remove-Item -Recurse -Force
    }
}

foreach ($t in $Targets) {
    if (-not $tasks.Contains($t)) { throw "Unknown target '$t'. Try: .\make.ps1 help" }
    & $tasks[$t]
}
