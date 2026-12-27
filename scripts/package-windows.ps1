$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$BootstrapperDir = Join-Path $RepoRoot "app/desktop/build/windows/nsis"
$AppBinary = Join-Path $RepoRoot "app/desktop/bin/parakh.exe"
$WorkerBinary = Join-Path $RepoRoot "app/desktop/bin/parakh-worker.exe"

if (-not (Test-Path $AppBinary) -or -not (Test-Path $WorkerBinary)) {
    throw "Build both parakh.exe and parakh-worker.exe before packaging."
}

& wails3 generate webview2bootstrapper -dir $BootstrapperDir
if ($LASTEXITCODE -ne 0) {
    throw "Could not prepare the WebView2 bootstrapper (exit $LASTEXITCODE)."
}

$Compiler = Get-Command makensis -ErrorAction SilentlyContinue
if (-not $Compiler) {
    $Candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} "NSIS/makensis.exe"),
        (Join-Path $env:ProgramFiles "NSIS/makensis.exe")
    )
    $CompilerPath = $Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $CompilerPath) {
        throw "makensis was not found. Install NSIS 3 before packaging."
    }
} else {
    $CompilerPath = $Compiler.Source
}
& $CompilerPath (Join-Path $RepoRoot "installer/parakh.nsi")
if ($LASTEXITCODE -ne 0) {
    throw "NSIS installer build failed (exit $LASTEXITCODE)."
}
