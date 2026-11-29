#!/usr/bin/env bash
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
OUT=${1:-"$ROOT/.tmp/native-class-output-probe"}
NTDLL=${NTDLL:-"$ROOT/.tmp/nt-ntdll.dll"}
LIBERNT_SYSTEM32="$ROOT/rust-micro/.tmp/libernt/tree/Windows/system32"

# Fetch verifies the pinned release. The import-only link DLLs below stay in OUT
# and are never runtime dependencies or image-staging inputs.
bash "$ROOT/rust-micro/scripts/fetch_libernt.sh"

find_tool() {
    if [[ -x "/opt/homebrew/opt/llvm/bin/$1" ]]; then
        printf '%s\n' "/opt/homebrew/opt/llvm/bin/$1"
    else
        command -v "$1"
    fi
}
CLANG=${CLANG:-$(find_tool clang)}
if [[ -z ${RUST_LLD:-} ]]; then
    SYSROOT=$(rustc +nightly --print sysroot)
    HOST=$(rustc +nightly -vV | sed -n 's/^host: //p')
    RUST_LLD="$SYSROOT/lib/rustlib/$HOST/bin/rust-lld"
fi
for path in "$NTDLL" "$LIBERNT_SYSTEM32/win32u.dll"; do
    [[ -f "$path" ]] || { printf 'Missing actual import dependency: %s\n' "$path" >&2; exit 1; }
done

mkdir -p "$OUT"
"$CLANG" --target=x86_64-pc-windows-msvc -ffreestanding -fno-builtin \
    -fno-stack-protector -mno-stack-arg-probe -fno-ident -std=c11 \
    -Wall -Wextra -Werror -O2 -c "$HERE/class_output_probe.c" \
    -o "$OUT/class_output_probe.obj"
"$CLANG" --target=x86_64-pc-windows-msvc -c "$HERE/import_anchor.S" \
    -o "$OUT/import_anchor.obj"
for library in ntdll win32u; do
    "$RUST_LLD" -flavor link /machine:x64 /dll /noentry /nodefaultlib /timestamp:0 \
        "/def:$HERE/$library.def" "/implib:$OUT/$library.lib" \
        "/out:$OUT/import-only-$library.dll" "$OUT/import_anchor.obj"
done
"$RUST_LLD" -flavor link /machine:x64 /subsystem:windows,5.2 /osversion:5.2 \
    /entry:WinMainCRTStartup /nodefaultlib /dynamicbase /nxcompat /timestamp:0 /fixed:no \
    "/out:$OUT/class_output_probe.exe" "$OUT/class_output_probe.obj" \
    "$OUT/ntdll.lib" "$OUT/win32u.lib"

# Resolve the exact imports against our staged source-built ntdll and pinned
# released win32u at nonpreferred image bases before this EXE can be staged.
cargo run --manifest-path "$ROOT/Cargo.toml" -p ntdll-dll-verify \
    --bin nt-win32k-seh-probe-verify -- \
    class-output "$OUT/class_output_probe.exe" "$NTDLL" "$LIBERNT_SYSTEM32/win32u.dll"
printf 'Prepared source-built class output probe (not executed): %s\n' \
    "$OUT/class_output_probe.exe"
