$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$SourceDir = if ($env:YARA_X_SOURCE_DIR) { $env:YARA_X_SOURCE_DIR } else { Join-Path $RepoRoot ".build/yara-x-source" }
$InstallDir = if ($env:YARA_X_INSTALL_DIR) { $env:YARA_X_INSTALL_DIR } else { Join-Path $RepoRoot ".build/yara-x-windows" }
$Commit = "ff2052503a06d660e71fb5acac4d4c43334c4b86"
$Target = "x86_64-pc-windows-gnu"

if (-not (Test-Path (Join-Path $SourceDir ".git"))) {
    git clone --filter=blob:none https://github.com/VirusTotal/yara-x.git $SourceDir
}
git -C $SourceDir fetch --depth=1 origin $Commit
git -C $SourceDir checkout --detach $Commit
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Push-Location $SourceDir
cargo cinstall --locked -p yara-x-capi --release --target $Target --library-type staticlib --prefix $InstallDir
$BuildExit = $LASTEXITCODE
Pop-Location
if ($BuildExit -ne 0) {
    throw "cargo cinstall failed with exit code $BuildExit"
}

Write-Output "YARA-X C API installed from $Commit for $Target"
Write-Output "Set PKG_CONFIG_PATH to the generated yara_x_capi.pc directory under $InstallDir"
