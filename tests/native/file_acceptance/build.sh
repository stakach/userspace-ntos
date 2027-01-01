#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
OUT=${1:-"$ROOT/.tmp/native-file-acceptance"}
NTDLL=${NTDLL:-"$ROOT/.tmp/nt-ntdll.dll"}
find_tool() {
    if [[ -x "/opt/homebrew/opt/llvm/bin/$1" ]]; then
        printf '%s\n' "/opt/homebrew/opt/llvm/bin/$1"
    else command -v "$1"; fi
}
CLANG=${CLANG:-$(find_tool clang)}
if [[ -z ${LLVM_DLLTOOL:-} ]] && [[ -x /opt/homebrew/opt/llvm/bin/llvm-dlltool ]]; then
    LLVM_DLLTOOL=/opt/homebrew/opt/llvm/bin/llvm-dlltool
fi
if [[ -z ${RUST_LLD:-} ]]; then
    SYSROOT=$(rustc +nightly --print sysroot)
    HOST=$(rustc +nightly -vV | sed -n 's/^host: //p')
    RUST_LLD="$SYSROOT/lib/rustlib/$HOST/bin/rust-lld"
fi
[[ -f "$NTDLL" ]] || { printf 'Missing built ntdll: %s\n' "$NTDLL" >&2; exit 1; }
mkdir -p "$OUT"
# `-ffreestanding` leaves the unwind tables out, but the program is unwound.
"$CLANG" --target=x86_64-pc-windows-msvc -ffreestanding -fno-builtin -funwind-tables \
    -fno-stack-protector -mno-stack-arg-probe -fno-ident -std=c11 \
    -Wall -Wextra -Werror -O2 -c "$HERE/file_acceptance.c" -o "$OUT/file_acceptance.obj"
# The 32-bit program it runs is part of it.
"$RUST_LLD" -flavor link /lib /machine:x86 "/def:$HERE/x86_child.def" "/out:$OUT/ntdll-x86.lib"
"$CLANG" --target=i386-pc-windows-msvc -ffreestanding -fno-builtin \
    -fno-stack-protector -mno-stack-arg-probe -fno-ident -std=c11 \
    -Wall -Wextra -Werror -O2 -c "$HERE/x86_child.c" -o "$OUT/x86_child.obj"
"$RUST_LLD" -flavor link /machine:x86 /subsystem:native,5.2 /osversion:5.2 /entry:NtProcessStartup \
    /nodefaultlib /dynamicbase /nxcompat /timestamp:0 /fixed:no /safeseh:no \
    "/out:$OUT/x86_child.exe" "$OUT/x86_child.obj" "$OUT/ntdll-x86.lib"
"$CLANG" --target=x86_64-pc-windows-msvc "-DX86_CHILD=\"$OUT/x86_child.exe\"" \
    -c "$HERE/x86_child_file.S" -o "$OUT/x86_child_file.obj"
"$CLANG" --target=x86_64-pc-windows-msvc -c "$HERE/unwind_frame.S" -o "$OUT/unwind_frame.obj"
if command -v "${LLVM_DLLTOOL:-llvm-dlltool}" >/dev/null 2>&1; then
    "${LLVM_DLLTOOL:-llvm-dlltool}" -m i386:x86-64 -d "$HERE/imports.def" -l "$OUT/ntdll.lib"
else
    # The definition file is the sole import list. The fallback link needs matching
    # dummy export bodies to produce an import library when llvm-dlltool is absent.
    cp "$HERE/import_anchor.S" "$OUT/import_anchor.S"
    awk '/^EXPORTS$/ { exports = 1; next }
         exports && NF {
             if ($1 !~ /^[A-Za-z_][A-Za-z0-9_]*$/) exit 1
             print "IMPORT_ANCHOR " $1
             count++
         }
         END { if (count == 0) exit 1 }' "$HERE/imports.def" >> "$OUT/import_anchor.S"
    "$CLANG" --target=x86_64-pc-windows-msvc -c "$OUT/import_anchor.S" -o "$OUT/import_anchor.obj"
    "$RUST_LLD" -flavor link /machine:x64 /dll /noentry /nodefaultlib /timestamp:0 \
        "/def:$HERE/imports.def" "/implib:$OUT/ntdll.lib" \
        "/out:$OUT/import-only-ntdll.dll" "$OUT/import_anchor.obj"
fi
"$RUST_LLD" -flavor link /machine:x64 /subsystem:native,5.2 /osversion:5.2 /entry:NtProcessStartup \
    /nodefaultlib /dynamicbase /nxcompat /timestamp:0 /fixed:no \
    "/out:$OUT/file_acceptance.exe" "$OUT/file_acceptance.obj" "$OUT/x86_child_file.obj" \
    "$OUT/unwind_frame.obj" "$OUT/ntdll.lib"
cargo run --manifest-path "$ROOT/Cargo.toml" -p ntdll-dll-verify \
    --bin nt-native-test-verify -- "$OUT/file_acceptance.exe" "$NTDLL" file-acceptance
printf 'Prepared native file fixture (not executed): %s\n' "$OUT/file_acceptance.exe"
