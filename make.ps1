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
# Never let uv fetch its own Python into a global folder: use an installed one.
$env:UV_PYTHON_DOWNLOADS  = 'never'

function Invoke-Step([string]$Exe, [string[]]$ArgList) {
    Write-Host "> $Exe $($ArgList -join ' ')" -ForegroundColor DarkGray
    & $Exe @ArgList
    if ($LASTEXITCODE -ne 0) { throw "'$Exe' failed with exit code $LASTEXITCODE" }
}

# uv creates and manages .venv. Use the one on PATH; with none, put a private copy
# under .cache\bootstrap (pip --target), never a global install. The copy inside
# .venv is not used for syncing: it cannot replace itself while it is running.
function Get-Uv {
    $onPath = Get-Command uv -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    $boot = Join-Path $PSScriptRoot '.cache\bootstrap'
    $found = Get-ChildItem -Path $boot -Filter 'uv.exe' -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $found) {
        # Out-Host: keep pip's output out of this function's return value.
        # --target touches nothing but $boot, so conflicts with global packages do not apply.
        & python -m pip install --quiet --no-warn-conflicts --target $boot 'uv>=0.13.7,<0.14' | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "could not install uv into $boot" }
        $found = Get-ChildItem -Path $boot -Filter 'uv.exe' -Recurse | Select-Object -First 1
    }
    return $found.FullName
}

# Git for Windows' bash, for the demo tape (Set Shell bash). `bash` on PATH is often
# WSL's (C:\Windows\System32\bash.exe); the demo is only tested with Git Bash.
function Get-GitBash {
    $git = Get-Command git -ErrorAction SilentlyContinue
    if (-not $git) { return $null }
    $dir = Split-Path -Parent $git.Source
    for ($i = 0; $i -lt 3 -and $dir; $i++) {
        $candidate = Join-Path $dir 'bin\bash.exe'
        if (Test-Path -LiteralPath $candidate) { return $candidate }
        $dir = Split-Path -Parent $dir
    }
    return $null
}

# Record docs/demo/demo.gif. The tape starts a throwaway gateway on 127.0.0.1 with
# its own config in a temporary folder; your gateway.yaml and audit log are not touched.
function Invoke-Demo {
    if (-not (Get-Command vhs -ErrorAction SilentlyContinue)) {
        [Console]::Error.WriteLine('make.ps1 demo: VHS is not installed, so the demo cannot be recorded.')
        [Console]::Error.WriteLine('Install it (it also needs ffmpeg): https://github.com/charmbracelet/vhs#installation')
        exit 1
    }
    $bash = Get-GitBash
    if (-not $bash) {
        [Console]::Error.WriteLine('make.ps1 demo: the tape runs in bash; install Git for Windows, which includes Git Bash: https://git-scm.com/download/win')
        exit 1
    }
    $savedPath = $env:PATH
    try {
        $env:PATH = (Split-Path -Parent $bash) + [IO.Path]::PathSeparator + $env:PATH
        Invoke-Step 'vhs' @('docs\demo\demo.tape')
    } finally {
        $env:PATH = $savedPath
    }
}

$tasks = [ordered]@{
    help      = { Write-Host "Targets: $($tasks.Keys -join ', ')" }
    deps      = { Invoke-Step (Get-Uv) @('sync', '--locked', '--extra', 'dev') }
    node      = { Invoke-Step 'npm' @('ci') }
    hooks     = { Invoke-Step "$Bin\pre-commit.exe" @('install') }
    models    = {
        Invoke-Step $Py @('scripts\download_models.py', 'BAAI/bge-base-en-v1.5', 'BAAI/bge-small-en-v1.5')
    }
    setup     = { & $tasks.deps; & $tasks.node; & $tasks.hooks; & $tasks.models }
    # The pinned uv inside .venv does the locking, so the lockfile format does not
    # depend on whichever uv happens to be on PATH. requirements.lock is an export of
    # uv.lock for tools that read the requirements format (pip-audit, Docker).
    lock      = {
        Invoke-Step "$Bin\uv.exe" @('lock')
        Invoke-Step "$Bin\uv.exe" @('export', '--locked', '--extra', 'dev', '--no-emit-project',
            '--format', 'requirements-txt', '-o', 'requirements.lock', '-q')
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
    sbom      = {
        New-Item -ItemType Directory -Force dist | Out-Null
        Invoke-Step "$Bin\cyclonedx-py.exe" @('requirements', 'requirements.lock', '--of', 'JSON', '-o', 'dist\sbom.cdx.json')
    }
    fuzz      = {
        $env:HYPOTHESIS_PROFILE = 'fuzz'
        if (-not $env:FUZZ_EXAMPLES) { $env:FUZZ_EXAMPLES = '20000' }
        Invoke-Step "$Bin\pytest.exe" @('-q', '-p', 'no:cacheprovider', 'tests\fuzz',
            'tests\test_properties_policy.py', 'tests\test_properties_sanitize.py')
    }
    # mutmut 3 forks for every mutant and does not start on Windows: run `make mutate`
    # in WSL, or let CI's weekly mutation job (.github/workflows/prove.yml) run it.
    mutate    = { throw "mutmut does not run on Windows; use WSL (make mutate) or CI's mutation job" }
    bench     = { Invoke-Step $Py @('benchmarks\bench.py', '--out', 'docs\benchmarks.md') }
    'eval-search' = { Invoke-Step $Py @('evals\search_eval.py', '--out', 'docs\search-eval.md') }
    demo      = { Invoke-Demo }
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
