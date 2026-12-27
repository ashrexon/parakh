#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source_dir=${YARA_X_SOURCE_DIR:-"$repo_root/.build/yara-x-source"}
install_dir=${YARA_X_INSTALL_DIR:-"$repo_root/.build/yara-x"}
commit=ff2052503a06d660e71fb5acac4d4c43334c4b86

if [ ! -d "$source_dir/.git" ]; then
	git clone --filter=blob:none https://github.com/VirusTotal/yara-x.git "$source_dir"
fi
git -C "$source_dir" fetch --depth=1 origin "$commit"
git -C "$source_dir" checkout --detach "$commit"
mkdir -p "$install_dir"
cd "$source_dir"
cargo cinstall --locked -p yara-x-capi --release --library-type staticlib --prefix "$install_dir"

printf 'YARA-X C API installed from %s\n' "$commit"
printf 'Set PKG_CONFIG_PATH to the yara_x_capi.pc directory under %s/lib\n' "$install_dir"
