#!/usr/bin/env bash
# mayhem/build.sh — build ns-3 (a module subset) sanitized + SanCov-instrumented, link the fuzz
# harnesses in mayhem/harnesses/ against it, and build the upstream test-runner with normal flags.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

# Build dirs live under build/ (gitignored upstream) so `git clean -ffdX` removes them.
FUZZ_MODULES="core;network;internet;sixlowpan;topology-read;uan;mobility"
TEST_MODULES="core;network;internet"
COMMON=(-DCMAKE_BUILD_TYPE=Release -DNS3_ASSERT=OFF -DNS3_LOG=OFF -DNS3_CCACHE=OFF
        -DNS3_PRECOMPILE_HEADERS=OFF -DNS3_WARNINGS_AS_ERRORS=OFF -DNS3_GTK3=OFF
        -DNS3_VISUALIZER=OFF -DNS3_PYTHON_BINDINGS=OFF -DNS3_FAST_LINKERS=OFF
        -DNS3_GSL=OFF -DNS3_SQLITE=OFF -DNS3_EIGEN=OFF -DNS3_EXAMPLES=OFF
        -DNS3_ENABLE_BUILD_VERSION=OFF -DNS3_EMU=OFF -DNS3_TAP=OFF)

# 1) Sanitized + coverage-instrumented library build (shared libs, so each module's TypeIds
#    register via their own static constructors in the usual order).
FUZZ_OUT="$SRC/build/mayhem-fuzz/out"
cmake -S "$SRC" -B "$SRC/build/mayhem-fuzz" "${COMMON[@]}" -DNS3_TESTS=OFF \
      -DNS3_ENABLED_MODULES="$FUZZ_MODULES" -DNS3_OUTPUT_DIRECTORY="$FUZZ_OUT" \
      -DCMAKE_C_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS" \
      -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake --build "$SRC/build/mayhem-fuzz" -j"$MAYHEM_JOBS"

# 2) Harnesses: fuzzer + standalone reproducer each.
LIBDIR="$FUZZ_OUT/lib"
LIBS=()
for m in core network internet sixlowpan topology-read uan mobility; do
  [ -f "$LIBDIR/libns3-dev-$m.so" ] || { echo "missing ns-3 module lib for $m" >&2; exit 1; }
done
# Link every built module (and its dependencies) so all TypeIds register at load time.
for f in "$LIBDIR"/libns3-dev-*.so; do LIBS+=("$f"); done
HFLAGS=(-std=c++23 -I"$FUZZ_OUT/include" -DNS3_BUILD_PROFILE_RELEASE)
LDF=(-Wl,--no-as-needed "${LIBS[@]}" -Wl,-rpath,"$LIBDIR")
OBJ="$SRC/build/mayhem-obj"; mkdir -p "$OBJ"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
for h in "$SRC"/mayhem/harnesses/fuzz_*.cc; do
  n=$(basename "$h" .cc)
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "${HFLAGS[@]}" -c "$h" -o "$OBJ/$n.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$n.o" "$OBJ/lsan_off.o" "${LDF[@]}" -o "/mayhem/$n"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/$n.o" "$OBJ/standalone_main.o" "$OBJ/lsan_off.o" "${LDF[@]}" -o "/mayhem/$n-standalone"
done

# 3) Upstream test-runner with the project's normal flags (independent build).
TEST_OUT="$SRC/build/mayhem-test/out"
cmake -S "$SRC" -B "$SRC/build/mayhem-test" "${COMMON[@]}" -DNS3_TESTS=ON \
      -DNS3_ENABLED_MODULES="$TEST_MODULES" -DNS3_OUTPUT_DIRECTORY="$TEST_OUT" \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$SRC/build/mayhem-test" -j"$MAYHEM_JOBS" --target test-runner
