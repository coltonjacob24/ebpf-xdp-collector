#!/usr/bin/env bash

set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

BASE="${1:-$HOME/ebpf-validation/phase-2.5g/infrastructure}"

mkdir -p "$BASE"
BASE="$(cd "$BASE" && pwd)"

RUN="$(mktemp -d "$BASE/run.XXXXXX")"
EVIDENCE_ID="XDP-2.5g.1EF-$(basename "$RUN")"

printf '%s\n' "$RUN" > "$BASE/latest-run.txt"

mkdir -p "$RUN/bin" "$RUN/tools"

CUSTODY="$RUN/chain_of_custody.txt"

record_action() {
    printf '%s | %s | %s | %s\n' \
        "$(date --iso-8601=seconds)" \
        "$(id -un)" \
        "$EVIDENCE_ID" \
        "$1" >> "$CUSTODY"
}

record_action "Evidence directory initialized"

cd "$ROOT"

{
    echo "Evidence ID: $EVIDENCE_ID"
    echo "Acquisition host: $(hostname)"
    echo "Acquisition account: $(id -un)"
    date --iso-8601=seconds
    git rev-parse HEAD
    git status --short
    go version
    uname -a
    nproc
    free -h
} > "$RUN/environment.txt"

git log -1 --format=fuller > "$RUN/commit.txt"

git diff HEAD -- \
    cmd/logging-test \
    internal/telemetry \
    scripts/validation \
    Makefile > "$RUN/source-diff.patch"

cp "$ROOT/scripts/validation/validate_logging_test.py" \
    "$RUN/tools/"

cp "$ROOT/scripts/validation/run_logging_validation.sh" \
    "$RUN/tools/"

go build -o "$RUN/bin/logging-test" ./cmd/logging-test

(
    cd "$RUN"
    sha256sum bin/logging-test tools/* > tools.sha256
    sha256sum -c tools.sha256
)

record_action "Executable built and validation tools hashed"

BIN="$RUN/bin/logging-test"
VALIDATOR="$RUN/tools/validate_logging_test.py"

run_case() {
    local name="$1"
    local mode="$2"
    local logs="$3"
    local errors="$4"
    local filtered="$5"
    local periodic="$6"
    local drops="$7"

    shift 7

    local dir="$RUN/$name"

    mkdir "$dir"

    local command=(
        "$BIN"
        "-mode=$mode"
        "-dir=$dir/logs"
        "$@"
    )

    printf '%q ' "${command[@]}" > "$dir/command.txt"
    printf '\n' >> "$dir/command.txt"

    record_action "Started scenario $name"

    date --iso-8601=seconds > "$dir/start_time.txt"

    local rc=0

    /usr/bin/time -v \
        -o "$dir/resources.txt" \
        timeout --kill-after=5s 60s \
        "${command[@]}" \
        > "$dir/stdout.txt" \
        2> "$dir/stderr.txt" || rc=$?

    printf '%s\n' "$rc" > "$dir/exit_code.txt"

    date --iso-8601=seconds > "$dir/end_time.txt"

    local validation_args=(
        "$dir"
        --mode "$mode"
        --logs "$logs"
        --errors "$errors"
        --filtered "$filtered"
    )

    if [[ "$periodic" == "yes" ]]; then
        validation_args+=(--require-periodic)
    fi

    if [[ "$drops" == "yes" ]]; then
        validation_args+=(--require-drops)
    fi

    local validation_rc=0

    python3 "$VALIDATOR" "${validation_args[@]}" \
        > "$dir/validation.txt" 2>&1 || validation_rc=$?

    cat "$dir/validation.txt"

    if [[ "$validation_rc" -eq 0 ]]; then
        echo PASS > "$dir/result.txt"
        record_action "Scenario $name independently validated"
    else
        echo FAIL > "$dir/result.txt"
        record_action "Scenario $name failed validation"
        return 1
    fi
}

suite() {
    echo "=== NORMAL FILE MODE ==="

    run_case normal file 1000 100 0 no no \
        -producers=1 \
        -messages=1000 \
        -interval=0 \
        -error-every=10 \
        -stats-interval=0 || return 1

    echo "=== FILTERED WORKLOAD ==="

    run_case filtered file 1000 100 1000 no no \
        -producers=1 \
        -messages=1000 \
        -interval=0 \
        -error-every=10 \
        -log-level=warn \
        -event-level=info \
        -stats-interval=0 || return 1

    echo "=== DISCARD MODE ==="

    run_case discard discard 40000 4000 0 no no \
        -producers=4 \
        -messages=10000 \
        -interval=0 \
        -error-every=10 \
        -stats-interval=0 || return 1

    echo "=== PERIODIC REPORTING ==="

    run_case periodic file 1000 100 0 yes no \
        -producers=2 \
        -messages=500 \
        -interval=1ms \
        -error-every=10 \
        -stats-interval=100ms || return 1

    echo "=== CONSTRAINED QUEUES ==="

    run_case constrained file 80000 80000 0 no yes \
        -producers=8 \
        -messages=10000 \
        -interval=0 \
        -error-every=1 \
        -log-buffer=1 \
        -err-buffer=1 \
        -stats-interval=0 || return 1

    echo "=== ERRORS DISABLED ==="

    run_case logs-only file 1000 0 0 no no \
        -producers=1 \
        -messages=1000 \
        -interval=0 \
        -error-every=0 \
        -stats-interval=0 || return 1

    echo "ALL RUNTIME SCENARIOS PASSED"
}

set +e

suite 2>&1 | tee "$RUN/suite-output.txt"

PIPE_RESULTS=("${PIPESTATUS[@]}")

set -e

RESULT="${PIPE_RESULTS[0]}"

if [[ "${PIPE_RESULTS[1]}" -ne 0 ]]; then
    RESULT=1
fi

printf '%s\n' "$RESULT" > "$RUN/suite_exit_code.txt"

record_action "Runtime suite completed with exit code $RESULT"

(
    cd "$RUN"
    sha256sum -c tools.sha256
)

record_action "Executable and validation tools reverified"

(
    cd "$RUN"

    find . -type f \
        ! -name SHA256SUMS \
        ! -name inventory.txt \
        -printf '%P | %s bytes\n' |
        sort > inventory.txt
)

record_action "Evidence inventory created; sealing acquisition"

(
    cd "$RUN"

    find . -type f ! -name SHA256SUMS -print0 |
        sort -z |
        xargs -0 sha256sum > SHA256SUMS

    sha256sum -c SHA256SUMS
)

ARCHIVE="$BASE/$(basename "$RUN").tar.gz"

tar -czf "$ARCHIVE" \
    -C "$BASE" "$(basename "$RUN")"

(
    cd "$BASE"
    sha256sum "$(basename "$ARCHIVE")" \
        > "$(basename "$ARCHIVE").sha256"

    sha256sum -c "$(basename "$ARCHIVE").sha256"
)

chmod a-w "$ARCHIVE"

printf '%s | %s | %s | %s\n' \
    "$(date --iso-8601=seconds)" \
    "$(id -un)" \
    "$EVIDENCE_ID" \
    "Archive created, verified and made read-only: $ARCHIVE" \
    > "$ARCHIVE.custody.txt"

echo
echo "Evidence ID: $EVIDENCE_ID"
echo "Evidence directory: $RUN"
echo "Evidence archive: $ARCHIVE"
echo "Suite exit code: $RESULT"

exit "$RESULT"

