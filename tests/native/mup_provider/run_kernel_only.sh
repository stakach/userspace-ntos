#!/usr/bin/env bash
# Exercise the real Mup/provider path without making win32k imports part of this gate.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"

THREAD_REGISTRATION_ONLY=0
if [ "${1:-}" = --thread-registration ]; then
  THREAD_REGISTRATION_ONLY=1
  shift
fi

BOOT_TIMEOUT_SECONDS="${BOOT_TIMEOUT_SECONDS:-180}"
if ! [[ "$BOOT_TIMEOUT_SECONDS" =~ ^[0-9]+$ ]] \
   || [ "$BOOT_TIMEOUT_SECONDS" -lt 1 ] \
   || [ "$BOOT_TIMEOUT_SECONDS" -gt 3600 ]; then
  echo "BOOT_TIMEOUT_SECONDS must be an integer from 1 through 3600" >&2
  exit 2
fi

tests/native/mup_provider/build.sh
NTOS_IMAGE_PROFILE=mup-provider NTOS_MUP_PROVIDER_KERNEL_ONLY=1 \
  ./run.sh --build-only

mkdir -p .tmp
RUN_LOG="${RUN_LOG:-$ROOT/.tmp/mup-provider-kernel-only-$(date +%Y%m%d-%H%M%S).log}"
: > "$RUN_LOG"
echo "Native Mup provider log: $RUN_LOG"
COMPLETION_FILE="$RUN_LOG"
COMPLETION_TEXT='[section-read-verified]'
COMPLETION_GRACE=15
if [ "$THREAD_REGISTRATION_ONLY" = 1 ]; then
  # Only the exact focused verifier can publish this private readiness marker.
  # The default Mup gate still waits for the section-read proof below.
  FOCUSED_READY=$(mktemp "$ROOT/.tmp/mup-thread-registration-ready.XXXXXX")
  python3 tests/native/mup_provider/verify_log.py --verify-log "$RUN_LOG" \
    --thread-registration --await-ready-file "$FOCUSED_READY" &
  FOCUSED_OBSERVER=$!
  cleanup_focused_observer() {
    if jobs -pr | grep -Fxq "$FOCUSED_OBSERVER"; then
      kill "$FOCUSED_OBSERVER" 2>/dev/null || true
    fi
    wait "$FOCUSED_OBSERVER" 2>/dev/null || true
    rm -f -- "$FOCUSED_READY"
  }
  trap cleanup_focused_observer EXIT
  COMPLETION_FILE="$FOCUSED_READY"
  COMPLETION_TEXT='thread-registration-ready'
  COMPLETION_GRACE=0
fi
set +e
python3 scripts/run_with_timeout.py \
  --seconds "$BOOT_TIMEOUT_SECONDS" \
  --cwd "$ROOT/rust-micro" \
  --failure-file "$RUN_LOG" \
  --failure-text '[provider-bugcheck] terminal' \
  --failure-text '[mup-provider-gate] terminal service-loop failure' \
  --failure-text '[read-forward-fail]' \
  --completion-file "$COMPLETION_FILE" \
  --completion-text "$COMPLETION_TEXT" \
  --completion-grace-seconds "$COMPLETION_GRACE" \
  -- ./scripts/run_specs.sh "$@" 2>&1 | tee -a "$RUN_LOG"
rc=${PIPESTATUS[0]}
set -e

if [ "$rc" != 0 ] && [ "$rc" != 3 ]; then
  echo "Mup provider boot did not complete (runner status $rc): $RUN_LOG" >&2
  exit 1
fi
if [ "$THREAD_REGISTRATION_ONLY" = 1 ]; then
  python3 tests/native/mup_provider/verify_log.py --verify-log "$RUN_LOG" --thread-registration
  echo "Focused kernel-only system thread wait/close and Mup registration verified: $RUN_LOG"
  exit 0
fi
# An accepted MUP query requires completed provider registration and a non-null security
# context. The final probe counters certify the complete query, not just an intermediate trace.
if ! grep -Fq '[mup-provider-gate] kernel-only native service loop' "$RUN_LOG" \
   || ! grep -Fq '[mup-driver-entry-open] create status=0x00000000 iosb=0x00000000 handle=1' "$RUN_LOG" \
   || ! grep -Fq '[mup-driver-entry-open] control=0xc000000d wait=0x00000000 write=0xc0000010 query=0xc0000010' "$RUN_LOG" \
   || ! grep -Fq '[mup-driver-entry-open] close status=0x00000000' "$RUN_LOG" \
   || ! grep -Fq '[mup-driver-entry-thread] timed=0x00000102 ended=0x00000000' "$RUN_LOG" \
   || ! grep -Fq 'PASS exec_mounted_volume_external_file_dispatch_font_read' "$RUN_LOG" \
   || ! grep -Fq 'PASS exec_mounted_volume_directory_create_query_close' "$RUN_LOG" \
   || ! grep -Fq 'PASS exec_mounted_volume_external_overlay_create_write_read_close' "$RUN_LOG" \
   || ! grep -Fq 'PASS exec_mounted_volume_installed_file_copy_up_and_delete' "$RUN_LOG" \
   || grep -Fq '[win32k-import] reject image' "$RUN_LOG" \
   || grep -Fq '!@src/component_scheduler.rs:' "$RUN_LOG" \
   || ! grep -Eq '\[mup-provider-probe\] status=0x00000000 queries=[1-9][0-9]* accepted=[1-9][0-9]* ' "$RUN_LOG" \
   || { ! grep -Eq '\[mup-provider-create\] probe-file created=[1-9][0-9]*' "$RUN_LOG" \
        && ! grep -Eq '\[mup-provider-probe\] status=0x00000000 queries=[1-9][0-9]* accepted=[1-9][0-9]* .*file-created=[1-9][0-9]* cleaned=[1-9][0-9]* closed=[1-9][0-9]*' "$RUN_LOG"; } \
   || ! grep -Eq '\[mup-provider-write-result\] status=0x00000000 info=10' "$RUN_LOG" \
   || ! grep -Eq '\[mup-provider-read\] count=[1-9][0-9]* bytes=10' "$RUN_LOG" \
   || { ! grep -Fq 'offset=0 call=0x00000000 wait=0x00000000 status=0x00000000 iosb=0x00000000 info=10 bytes-match=1' "$RUN_LOG" \
        && ! grep -Fq '[read-forward-verified-0]' "$RUN_LOG"; } \
   || ! grep -Fq '[mup-provider-read-pending-dispatch] status=0x00000103' "$RUN_LOG" \
   || ! grep -Eq '\[mup-provider-read-pending-complete\] count=3 bytes=30' "$RUN_LOG" \
   || ! grep -Fq '[read-forward-verified-1]' "$RUN_LOG" \
   || [ "$(grep -Fc '[mup-provider-read-pending-complete]' "$RUN_LOG")" -ne 1 ] \
   || ! grep -Fq '[mup-provider-flush] count=1' "$RUN_LOG" \
   || ! grep -Fq '[flush-forward-verified-0]' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-flush-pending-dispatch] status=0x00000103' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-flush-pending-complete] count=2' "$RUN_LOG" \
   || ! grep -Fq '[flush-forward-verified-1]' "$RUN_LOG" \
   || [ "$(grep -Fc '[mup-provider-flush-pending-complete]' "$RUN_LOG")" -ne 1 ] \
   || ! grep -Fq '[mup-provider-query-file] count=1 class=5 bytes=24' "$RUN_LOG" \
   || ! grep -Fq '[query-forward-verified-0]' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-query-file-pending-dispatch] status=0x00000103' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-query-file-pending-complete] count=2 bytes=24' "$RUN_LOG" \
   || ! grep -Fq '[query-forward-verified-1]' "$RUN_LOG" \
   || [ "$(grep -Fc '[mup-provider-query-file-pending-complete]' "$RUN_LOG")" -ne 1 ] \
   || ! grep -Fq '[mup-provider-query-file] count=3 class=5 bytes=24' "$RUN_LOG" \
   || ! grep -Fq '[zw-query-file-verified]' "$RUN_LOG" \
   || ! grep -Fq '[zw-read-file-verified]' "$RUN_LOG" \
   || grep -Fq '[read-forward-fail]' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-section-create] count=1' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-section-query-pending-dispatch] class=5 bytes=24' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-section-query-pending-complete] class=5 bytes=24' "$RUN_LOG" \
   || [ "$(grep -Fc '[mup-provider-section-query-pending-complete]' "$RUN_LOG")" -ne 1 ] \
   || ! grep -Fq '[section-query-verified-5]' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-section-query-internal] bytes=8' "$RUN_LOG" \
   || ! grep -Fq '[section-query-verified-6]' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-section-read-pending-dispatch] bytes=4096' "$RUN_LOG" \
   || ! grep -Fq '[mup-provider-section-read-pending-complete] bytes=4096' "$RUN_LOG" \
   || [ "$(grep -Fc '[mup-provider-section-read-pending-complete]' "$RUN_LOG")" -ne 1 ] \
   || ! grep -Fq '[section-read-verified]' "$RUN_LOG" \
   || { ! grep -Eq '\[mup-provider-probe\] status=0x00000000 queries=[1-9][0-9]* accepted=[1-9][0-9]* .*file-created=[1-9][0-9]* cleaned=[1-9][0-9]* closed=[1-9][0-9]*' "$RUN_LOG" \
        && { ! grep -Eq '\[mup-provider-cleanup\] probe-file cleaned=[1-9][0-9]*' "$RUN_LOG" \
             || ! grep -Eq 'probe-file closed=[1-9][0-9]*' "$RUN_LOG"; }; }; then
  echo "Mup/provider registration, immediate/pending IRPs, section-shaped metadata/page READ, Zw READ/QUERY, WRITE, and File lifecycle proof incomplete: $RUN_LOG" >&2
  exit 1
fi

python3 tests/native/mup_provider/verify_log.py --verify-log "$RUN_LOG"

echo "Mup/provider registration, File WRITE, immediate/pending cross-domain READ, FLUSH and QUERY_INFORMATION, controlled pending failures, section-shaped class 5/class 6 metadata and pending page READ, Zw READ/QUERY, and CREATE/CLEANUP/CLOSE verified (IRP-level only), plus native system thread wait/close: $RUN_LOG"
