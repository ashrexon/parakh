#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"
mkdir -p test-results

targets=(
	"internal/filetype:FuzzDetect:fuzz-filetype-10m.txt"
	"internal/pecheck:FuzzParse:fuzz-pecheck-10m.txt"
	"internal/archivecheck:FuzzInspect:fuzz-archivecheck-10m.txt"
	"internal/pdfcheck:FuzzInspect:fuzz-pdfcheck-10m.txt"
	"internal/officecheck:FuzzInspect:fuzz-officecheck-10m.txt"
	"internal/scan:FuzzAnalyzeOpened:fuzz-scan-10m.txt"
)

for target in "${targets[@]}"; do
	package=${target%%:*}
	remainder=${target#*:}
	fuzzer=${remainder%%:*}
	log=${remainder#*:}
	printf 'Fuzzing %s/%s for ten minutes\n' "$package" "$fuzzer"
	go test -tags static_link -run='^$' -fuzz="^${fuzzer}$" -fuzztime=10m -parallel=2 "./${package}" 2>&1 | tee "test-results/${log}"
done
