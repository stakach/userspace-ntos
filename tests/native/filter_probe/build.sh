#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
OUT=${1:-"$ROOT/.tmp/native-filter-probe"}

find_tool() {
    if [[ -x "/opt/homebrew/opt/llvm/bin/$1" ]]; then
        printf '%s\n' "/opt/homebrew/opt/llvm/bin/$1"
    else command -v "$1"; fi
}
CLANG=${CLANG:-$(find_tool clang)}
if [[ -z ${RUST_LLD:-} ]]; then
    SYSROOT=$(rustc +nightly --print sysroot)
    HOST=$(rustc +nightly -vV | sed -n 's/^host: //p')
    RUST_LLD="$SYSROOT/lib/rustlib/$HOST/bin/rust-lld"
fi
mkdir -p "$OUT"
"$CLANG" --target=x86_64-pc-windows-msvc -c "$HERE/import_anchor.S" -o "$OUT/import_anchor.obj"
for library in kernel32 ws2_32 fwpuclnt; do
    "$RUST_LLD" -flavor link /machine:x64 /dll /noentry /nodefaultlib /timestamp:0 \
        "/def:$HERE/$library.def" "/implib:$OUT/$library.lib" \
        "/out:$OUT/import-only-$library.dll" "$OUT/import_anchor.obj"
done
"$CLANG" --target=x86_64-pc-windows-msvc -ffreestanding -fno-builtin -fshort-wchar \
    -fno-stack-protector -mno-stack-arg-probe -fno-ident -std=c11 \
    -Wall -Wextra -Werror -O2 -c "$HERE/filter_probe.c" -o "$OUT/filter_probe.obj"
"$RUST_LLD" -flavor link /machine:x64 /subsystem:console,5.2 /osversion:5.2 \
    /entry:mainCRTStartup /nodefaultlib /dynamicbase /nxcompat /timestamp:0 /fixed:no \
    "/out:$OUT/filter_probe.exe" "$OUT/filter_probe.obj" \
    "$OUT/kernel32.lib" "$OUT/ws2_32.lib" "$OUT/fwpuclnt.lib"
printf 'Prepared filter probe: %s\n' "$OUT/filter_probe.exe"
