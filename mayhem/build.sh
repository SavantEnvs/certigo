#!/usr/bin/env bash
#
# mayhem/build.sh — builds certigo's go-fuzz harnesses as ASan libFuzzer binaries
# (go-fuzz-build -libfuzzer + clang link) and the project's own test binaries.
#
# Air-gapped contract (SPEC §6.5): modules resolve from the in-image cache first
# ($GOMODCACHE file proxy), network only as a fallback on the first online build.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
# OSS-Fuzz Go path is ASan-only for the libFuzzer link.
: "${SANITIZER_FLAGS=-fsanitize=address}"
: "${MAYHEM_JOBS:=$(nproc)}"
export CC CXX LIB_FUZZING_ENGINE SANITIZER_FLAGS MAYHEM_JOBS
: "${GO_DEBUG_FLAGS:=-g -gdwarf-3}"

export GOFLAGS="${GOFLAGS:--mod=mod}"
export GOPROXY="${GOPROXY:-file://$(go env GOMODCACHE)/cache/download,https://proxy.golang.org,direct}"

: "${SRC:=/mayhem}"
cd "$SRC"
go version

go get github.com/dvyukov/go-fuzz/go-fuzz-dep

OUT="$SRC/mayhem/build-out"
mkdir -p "$OUT"

# The pinned go-fuzz-build already exports LLVMFuzzerInitialize (cgo wrapper that waits for the Go
# runtime init), so the template's  shim would be a duplicate symbol: not used.
LSAN_O="$OUT/lsan_off.o"
$CXX $SANITIZER_FLAGS $GO_DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$LSAN_O"

# <dir under mayhem/> == Mayhem target name; the binary is /mayhem/fuzz_<target> (/mayhem/jceks and
# /mayhem/pkcs7 are upstream source dirs).
for T in readcerts readcerts_pkcs12 jceks pkcs7 display dsn verify; do
  TARGET="fuzz_$T"
  echo "=== building $TARGET (go-fuzz-build -libfuzzer) ==="
  (
    cd "$SRC/mayhem/$T"
    go-fuzz-build -libfuzzer -o "$OUT/$TARGET.a"
  )
  $CXX $SANITIZER_FLAGS $LIB_FUZZING_ENGINE $GO_DEBUG_FLAGS "$LSAN_O" \
      "$OUT/$TARGET.a" -o "/mayhem/$TARGET"
  nm "/mayhem/$TARGET" | grep ' T LLVMFuzzerInitialize$' >/dev/null \
    || { echo "build.sh: LLVMFuzzerInitialize missing from /mayhem/$TARGET" >&2; exit 1; }
  echo "built /mayhem/$TARGET"
done

# The project's own test suite, built with NORMAL flags (mayhem/test.sh only runs it).
for PKG in jceks pkcs7 cli; do
  go test -c -o "$OUT/$PKG.test" "./$PKG"
done
echo "build.sh complete"
