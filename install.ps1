<#
.SYNOPSIS
    mcp-gateway-guard installer for Windows (PowerShell 5.1 or 7).

.DESCRIPTION
        irm https://raw.githubusercontent.com/vinayak533/mcp-gateway/main/install.ps1 | iex
        .\install.ps1                      # from a clone: installs that checkout
        .\install.ps1 -InitArgs --yes      # arguments for `mcp-gateway-guard init`

    What it does, in order:
      1. installs uv (https://docs.astral.sh/uv/) if it is not on PATH; uv brings
         its own Python 3.11+ if the system has none;
      2. installs mcp-gateway-guard as a uv tool, in its own environment, with bytecode
         compiled (a faster first start, which MCP clients wait on);
      3. downloads the search model (about 200 MB; the gateway works without it,
         with keyword search, until it is there);
      4. runs `mcp-gateway-guard init` (imports the MCP servers your clients use, writes a
         starter policy, and offers to route each client through the gateway:
         every client file is backed up, `mcp-gateway-guard undo` restores them);
      5. runs `mcp-gateway-guard doctor`.

    With `irm | iex` there are no parameters: use the environment variables
    MCP_GATEWAY_GUARD_SOURCE, MCP_GATEWAY_GUARD_VERSION, MCP_GATEWAY_GUARD_NO_MODEL=1, MCP_GATEWAY_GUARD_NO_INIT=1,
    MCP_GATEWAY_GUARD_NO_MODIFY_PATH=1 and MCP_GATEWAY_GUARD_INIT_ARGS (e.g. "--yes").

.PARAMETER Source
    What to install: a package spec, a wheel, a folder or a git URL. Default: this
    checkout when run from one, else `mcp-gateway-guard` from PyPI.
#>
[CmdletBinding()]
param(
    [string]$Source = $env:MCP_GATEWAY_GUARD_SOURCE,
    [string]$Version = $env:MCP_GATEWAY_GUARD_VERSION,
    [switch]$NoModel = ($env:MCP_GATEWAY_GUARD_NO_MODEL -eq '1'),
    [switch]$NoInit = ($env:MCP_GATEWAY_GUARD_NO_INIT -eq '1'),
    [switch]$NoModifyPath = ($env:MCP_GATEWAY_GUARD_NO_MODIFY_PATH -eq '1'),
    [string[]]$InitArgs = @()
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

function Write-Step([string]$Message) { [Console]::Error.WriteLine("mcp-gateway-guard install: $Message") }
function Stop-Install([string]$Message) { Write-Step "error: $Message"; throw "mcp-gateway-guard install failed: $Message" }
function Invoke-Native([string]$Exe, [string[]]$Arguments, [switch]$Quiet) {
    # Native tools write progress to stderr. Under 'Stop', Windows PowerShell 5.1
    # turns each such line into a terminating error when output is redirected
    # (2>&1, a CI log), so the tools run under 'Continue' and their exit code decides.
    if (-not $Quiet) { Write-Step "+ $Exe $($Arguments -join ' ')" }
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments | Out-Host
    } finally {
        $ErrorActionPreference = $saved
    }
    return $LASTEXITCODE
}

function Get-NativeOutput([string]$Exe, [string[]]$Arguments) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @Arguments 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        return (($out | Out-String).Trim())
    } finally {
        $ErrorActionPreference = $saved
    }
}

if (-not $InitArgs -and $env:MCP_GATEWAY_GUARD_INIT_ARGS) { $InitArgs = $env:MCP_GATEWAY_GUARD_INIT_ARGS -split '\s+' | Where-Object { $_ } }

# 1. uv
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    foreach ($dir in @("$HOME\.local\bin", "$HOME\.cargo\bin")) {
        if (Test-Path (Join-Path $dir 'uv.exe')) { $env:PATH = "$dir;$env:PATH" }
    }
}
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Step 'uv is not installed; installing it from astral.sh'
    if ($NoModifyPath) { $env:UV_NO_MODIFY_PATH = '1' }
    Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
    $env:PATH = "$HOME\.local\bin;$env:PATH"
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        Stop-Install 'uv was installed but is not on PATH; open a new terminal and run this again'
    }
}
Write-Step "using $(Get-NativeOutput uv @('--version'))"

# 2. mcp-gateway-guard
$here = if ($PSCommandPath) { Split-Path -Parent $PSCommandPath } else { $null }
$spec = if ($Source) {
    $Source
} elseif ($here -and (Test-Path (Join-Path $here 'pyproject.toml')) -and
          (Select-String -Path (Join-Path $here 'pyproject.toml') -Pattern '^name = "mcp-gateway-guard"' -Quiet)) {
    Write-Step "installing this checkout: $here"
    $here
} elseif ($Version) {
    "mcp-gateway-guard==$Version"
} else {
    'mcp-gateway-guard'
}
if (($spec -match '^(\.|/|\\|[A-Za-z]:)' -or $spec -like '*.whl') -and -not (Test-Path $spec)) {
    Stop-Install "$spec does not exist"
}
if ((Invoke-Native uv @('tool', 'install', '--force', '--compile-bytecode', $spec)) -ne 0) {
    if ($spec -match '^mcp-gateway-guard(==.*)?$') {
        Stop-Install "could not install $spec from PyPI. From a clone, run .\install.ps1 in it, or set MCP_GATEWAY_GUARD_SOURCE to a wheel, folder or git URL"
    }
    Stop-Install "could not install $spec"
}

$toolBin = Get-NativeOutput uv @('tool', 'dir', '--bin')
if (-not $toolBin) { Stop-Install "'uv tool dir --bin' failed" }
if (-not (($env:PATH -split ';') -contains $toolBin)) {
    $env:PATH = "$toolBin;$env:PATH"
    if ($NoModifyPath) {
        Write-Step "$toolBin is not on your PATH (MCP_GATEWAY_GUARD_NO_MODIFY_PATH is set): add it yourself"
    } else {
        $null = Invoke-Native uv @('tool', 'update-shell') -Quiet
        Write-Step "added $toolBin to your PATH; open a new terminal to use mcp-gateway-guard there"
    }
}
$guard = Join-Path $toolBin 'mcp-gateway-guard.exe'
$installed = Get-NativeOutput $guard @('--version')
if (-not $installed) { Stop-Install "mcp-gateway-guard was installed but does not start: run '$guard --version' to see why" }
Write-Step "installed $installed"

# 3. the search model
if (-not $NoModel) {
    if ((Invoke-Native $guard @('models', 'download')) -ne 0) {
        Write-Step "the model download failed: search uses keywords until it works (run 'mcp-gateway-guard models download' later)"
    }
}

# 4 and 5. configuration
if ($NoInit) {
    Write-Step 'done. Next: mcp-gateway-guard init, then mcp-gateway-guard doctor'
    return
}
$interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
if (-not $interactive) {
    # Nobody to ask: write the files, but leave the client configs alone.
    Write-Step 'no terminal to ask questions on: running init with --yes --no-rewrite'
    $InitArgs = @($InitArgs) + @('--yes', '--no-rewrite')
}
# A statement of its own, not inside Invoke-Native: there its output would be piped,
# and a pipe holds back the questions `init` asks until each line ends.
Write-Step "+ $guard init $($InitArgs -join ' ')"
$ErrorActionPreference = 'Continue'
& $guard init @InitArgs
$initExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($initExit -ne 0) {
    Stop-Install "'mcp-gateway-guard init' failed (see above); run it again when fixed"
}
if ((Invoke-Native $guard @('doctor')) -ne 0) {
    Write-Step "doctor found problems (above); 'mcp-gateway-guard doctor' checks again"
}
Write-Step 'done. Restart your MCP clients so they start the gateway. Undo the client changes with: mcp-gateway-guard undo'
