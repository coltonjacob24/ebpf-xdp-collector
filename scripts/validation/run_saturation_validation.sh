#!/usr/bin/env bash

set -euo pipefail
umask 077

export LC_ALL=C
export TZ=UTC

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

BASE="${1:-$HOME/ebpf-validation/phase-2.5g/saturation}"

mkdir -p "$BASE"
BASE="$(cd "$BASE" && pwd)"

RUN="$(mktemp -d "$BASE/matrix.XXXXXX")"

EVIDENCE_ID="XDP-2.5g.2-$(basename "$RUN")"

printf '%s\n' "$RUN" > "$BASE/latest-matrix.txt"

mkdir -p "$RUN/bin" "$RUN/tools" "$RUN/experiments"

record_action() {
    printf '%s | %s | %s | %s\n' \
        "$(date -u --iso-8601=seconds)" \
        "$(id -un)" \
        "$EVIDENCE_ID" \
        "$1" >> "$RUN/chain_of_custody.txt"
}

record_action "Experimental acquisition initialized"

cd "$ROOT"

{
    date -u --iso-8601=seconds
    hostname
    git rev-parse HEAD
    git status --short
    go version
    go env GOOS GOARCH GOMAXPROCS
    uname -a
    lscpu
    free -h
    df -h "$RUN"
    printf 'GOMAXPROCS environment: %s\n' "${GOMAXPROCS:-unset}"
} > "$RUN/environment.txt"

git rev-parse HEAD > "$RUN/commit.txt"

git diff HEAD -- \
    cmd/logging-test \
    internal/telemetry \
    internal/logging \
    internal/errors \
    internal/consumerstats \
    scripts/validation \
    go.mod go.sum \
    > "$RUN/source-diff.patch"

cp scripts/validation/validate_logging_test.py \
    scripts/validation/summarize_saturation.py \
    scripts/validation/run_saturation_validation.sh \
    "$RUN/tools/"

go build -o "$RUN/bin/logging-test" ./cmd/logging-test

(
    cd "$RUN"
    sha256sum bin/logging-test tools/* > tools.sha256
    sha256sum -c tools.sha256
)

record_action "Executable and analysis tools acquired and verified"

python3 - <<'PY' > "$RUN/experiment-order.txt"
import random

rng = random.Random(2502)

capacities = [1, 16, 64, 256, 1024, 4096, 16384]

for round_number in range(1, 6):
    order = capacities.copy()
    rng.shuffle(order)

    for capacity in order:
        print(round_number, capacity)
PY

BIN="$RUN/bin/logging-test"
VALIDATOR="$RUN/tools/validate_logging_test.py"

run_case() {
    local round_number="$1"
    local capacity="$2"

    local name
    printf -v name 'round-%02d-capacity-%05d' \
        "$round_number" "$capacity"

    local dir="$RUN/experiments/$name"

    mkdir "$dir" || return 1

    printf 'round=%s\ncapacity=%s\n' \
        "$round_number" "$capacity" \
        > "$dir/metadata.txt"

    local command=(
        "$BIN"
        "-mode=file"
        "-producers=8"
        "-messages=10000"
        "-interval=0"
        "-error-every=1"
        "-log-level=info"
        "-event-level=info"
        "-log-buffer=$capacity"
        "-err-buffer=$capacity"
        "-stats-interval=0"
        "-dir=$dir/logs"
    )

    printf '%q ' "${command[@]}" > "$dir/command.txt"
    printf '\n' >> "$dir/command.txt"

    record_action "Started $name"

    date -u --iso-8601=seconds > "$dir/start_time.txt"

    local rc=0

    /usr/bin/time -v \
        -o "$dir/resources.txt" \
        timeout --kill-after=5s 60s \
        "${command[@]}" \
        > "$dir/stdout.txt" \
        2> "$dir/stderr.txt" || rc=$?

    printf '%d\n' "$rc" > "$dir/exit_code.txt"

    date -u --iso-8601=seconds > "$dir/end_time.txt"

    local validation_rc=0

    python3 "$VALIDATOR" \
        "$dir" \
        --mode file \
        --logs 80000 \
        --errors 80000 \
        > "$dir/validation.txt" 2>&1 || validation_rc=$?

    printf '%d\n' "$validation_rc" \
        > "$dir/validation_exit_code.txt"

    if [[ "$rc" -ne 0 || "$validation_rc" -ne 0 ]]; then
        echo FAIL > "$dir/result.txt"
        record_action "Experiment $name failed"
        cat "$dir/validation.txt"
        return 1
    fi

    echo PASS > "$dir/result.txt"

    record_action "Experiment $name independently validated"

    printf '%-30s ' "$name"

    grep 'Independent checks:' "$dir/validation.txt"

    grep -E \
        '^(log_queue_drop_percent|error_queue_drop_percent|effective_write_rate)=' \
        "$dir/stdout.txt"

    sleep 1
}

suite() {
    local round_number capacity

    while read -r round_number capacity; do
        run_case "$round_number" "$capacity" || return 1
    done < "$RUN/experiment-order.txt"

    echo "ALL 35 EXPERIMENTS PASSED"
}

set +e

suite 2>&1 | tee "$RUN/suite-output.txt"

PIPE_RESULTS=("${PIPESTATUS[@]}")

set -e

RESULT="${PIPE_RESULTS[0]}"

if [[ "${PIPE_RESULTS[1]}" -ne 0 ]]; then
    RESULT=1
fi

if [[ "$RESULT" -eq 0 ]]; then
    python3 "$RUN/tools/summarize_saturation.py" \
        "$RUN" > "$RUN/analysis.txt" 2>&1 || RESULT=$?

    cat "$RUN/analysis.txt"
fi

printf '%d\n' "$RESULT" > "$RUN/suite_exit_code.txt"

record_action "Experimental suite completed with exit code $RESULT"

(
    cd "$RUN"
    sha256sum -c tools.sha256
)

record_action "Executable and analysis tools reverified"

(
    cd "$RUN"

    find . -type f \
        ! -name SHA256SUMS \
        ! -name inventory.txt \
        -printf '%P | %s bytes\n' |
        sort > inventory.txt
)

record_action "Evidence inventory completed; sealing acquisition"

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
    "$(date -u --iso-8601=seconds)" \
    "$(id -un)" \
    "$EVIDENCE_ID" \
    "Archive created and verified: $ARCHIVE" \
    > "$ARCHIVE.custody.txt"

echo
echo "Evidence ID: $EVIDENCE_ID"
echo "Evidence directory: $RUN"
echo "Evidence archive: $ARCHIVE"
echo "Suite exit code: $RESULT"

exit "$RESULT"
