# Native Win32k SEH Probe Fixture

This isolated `win32k-seh-probe` image profile tests whether a real win32k
access violation returns through its own structured exception handler without
panicking the root service. It preserves the normal LiberNT shell and released
binaries, including `win32u.dll` and `acpi.sys`; the image stages this project's
source-built `ntdll.dll` and two test executables.

`seh_probe_run_setup.exe` is a native BootExecute command. It creates and
reads back `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\NtosWin32kSehProbe`
as `REG_EXPAND_SZ` containing
`%SystemRoot%\System32\seh_probe_acceptance.exe`. Explorer executes that
ordinary Run value after normal shell initialization. The production image
contains neither the setup command nor the test executables.

`seh_probe_acceptance.exe` is a GUI process that loads `user32.dll`, without which
win32k cannot make its thread a GUI thread, and imports the **released**
`win32u.dll!NtGdiCombineTransform`. The pinned LiberNT implementation first
calls `ProbeForWrite` on the output inside `_SEH2_TRY`, then catches the
exception and returns `FALSE`. The fixture passes output address `0x8` and
two valid identity transforms. This low, nonzero address passes the PE probe's
range and alignment checks but faults on its first page touch. After the call,
the same process queries its PID again, emits the returned `FALSE`, and exits
through `NtTerminateProcess`. A `FALSE` receipt alone is insufficient: the
native log must show one physical fault at address `0x8` in the admitted PE
probe, a matching handled-restore token and lane/Reply, the post-call receipt,
and no root panic or replay. The Explorer screenshot and reboot gate are
separate acceptance evidence.

Before that, the fixture proves `ProbeForRead`. Two identity transforms must
combine. The same call must then return `FALSE` and write nothing when its input
is the kernel's mapping of `KUSER_SHARED_DATA`. win32k reads that page itself, so
no CPU fault can explain the refusal; only the probe's own raise can.

The fault and restore serial receipts are compiled only for this isolated image
profile. They select the exact `0x8` access violation in the admitted probe
frame; ordinary production builds do not emit fixture diagnostics.

## Build and staging

The sole build/test owner runs
`bash tests/native/win32k_seh_probe/build.sh` after the source-built ntdll
and verified pinned LiberNT System32 tree are staged. The script uses Clang,
nightly Rust's `rust-lld`, and Cargo. Its PE verifier must resolve exact
declared imports against the actual ntdll and released win32u images at
nonpreferred bases and check IAT readback before any image staging. The
generated `import-only-*.dll` files contain trap anchors solely to create
import libraries; they must never be staged or used as runtime dependencies.

Only `seh_probe_run_setup.exe` and `seh_probe_acceptance.exe` belong in the
explicit test profile's System32 directory. Authenticated production-disk
migration rejects nonproduction overlays, so this fixture uses a fresh
verified test-profile disk. A successful static PE check or fixture exit does
not establish fault recovery without the matched native receipts.
