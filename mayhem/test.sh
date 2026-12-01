#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# ns-3's own test-runner (built by build.sh with normal flags). Each suite asserts computed values
# (header round trips, checksums, fragment reassembly, TCP state/window behaviour, ...) and prints
# "PASS <suite>" only when every check in it held.
RUNNER="$SRC/build/mayhem-test/out/utils/ns3-dev-test-runner"
[ -x "$RUNNER" ] || RUNNER=$(ls "$SRC"/build/mayhem-test/out/utils/*test-runner* 2>/dev/null | head -1)
if [ ! -x "$RUNNER" ]; then echo "test-runner missing — build.sh did not build it" >&2; emit_ctrf ns3-test-runner 0 1; exit 1; fi
SUITES="time int64x64 attributes object callback config length data-rate buffer packet packet-metadata
packetbb-test-suite ipv4-header ipv6-address ipv4-fragmentation ipv6-fragmentation ipv6-extension-header
icmp icmp-checksum udp tcp-header tcp-option tcp-zero-window-test tcp-sack-permitted tcp-rx-buffer tcp-tx-buffer"
TMPD=$(mktemp -d)
passed=0; failed=0
for s in $SUITES; do
  out=$("$RUNNER" --suite="$s" --tempdir="$TMPD" 2>&1)
  if printf '%s\n' "$out" | grep -qE "^PASS $s "; then passed=$((passed+1)); else failed=$((failed+1)); echo "FAILED suite $s:"; printf '%s\n' "$out" | tail -20; fi
done
rm -rf "$TMPD"
emit_ctrf ns3-test-runner "$passed" "$failed" 0
