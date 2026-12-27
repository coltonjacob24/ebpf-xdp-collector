#!/usr/bin/env bash

set -euo pipefail
umask 077

export LC_ALL=C
export TZ=UTC

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

cd "$ROOT"

BASE="${1:-$HOME/ebpf-validation/phase-2.5g/live-saturation}"

mkdir -p "$BASE"

BASE="$(realpath "$BASE")"

RUN="$(mktemp -d "$BASE/runtime-controls.XXXXXX")"

[[ "$RUN" == "$BASE"/runtime-controls.* ]]
[[ ! -e "$RUN/SHA256SUMS" ]]
[[ -z "$(find "$RUN" -mindepth 1 -print -quit)" ]]

EVIDENCE_ID="XDP-2.5g.4-$(basename "$RUN")"

mkdir -p "$RUN/bin" "$RUN/tools"

echo "Evidence directory: $RUN"

custody() {
    printf '%s | %s | %s | %s\n' \
        "$(date -u --iso-8601=seconds)" \
        "$(id -un)" \
        "$EVIDENCE_ID" \
        "$*" >> "$RUN/chain_of_custody.txt"
}

custody "Runtime control acquisition initialized"

{
    date -u --iso-8601=seconds
    hostname
    uname -a
    go version
    python3 --version
    nproc
    free -h
} > "$RUN/environment.txt"

git rev-parse HEAD > "$RUN/commit.txt"
git status --short > "$RUN/git-status.txt"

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
    scripts/validation/validate_saturation_warnings.py \
    scripts/validation/validate_monitor_controls.py \
    scripts/validation/run_monitor_controls.sh \
    "$RUN/tools/"

go build -o "$RUN/bin/logging-test" ./cmd/logging-test

(
    cd "$RUN"
    sha256sum bin/logging-test tools/* > tools.sha256
    sha256sum -c tools.sha256
)

run_case() {
    local name="$1"
    local mode="$2"
    local minimum="$3"
    local event_level="$4"
    local producers="$5"
    local messages="$6"
    local interval="$7"
    local error_every="$8"
    local stats_interval="$9"

    local dir="$RUN/$name"

    mkdir "$dir"

    local logs=$((producers * messages))
    local errors=$((producers * (messages / error_every)))

    local command=(
        "$RUN/bin/logging-test"
        "-mode=$mode"
        "-log-level=$minimum"
        "-event-level=$event_level"
        "-producers=$producers"
        "-messages=$messages"
        "-interval=$interval"
        "-error-every=$error_every"
        "-stats-interval=$stats_interval"
        "-log-buffer=4096"
        "-err-buffer=1024"
        "-dir=$dir/logs"
    )

    printf '%q ' "${command[@]}" > "$dir/command.txt"
    printf '\n' >> "$dir/command.txt"

    custody "Starting $name"

    date -u --iso-8601=seconds > "$dir/start_time.txt"

    local result=0

    /usr/bin/time -v \
        -o "$dir/resources.txt" \
        timeout --kill-after=5s 120s \
        "${command[@]}" \
        > "$dir/stdout.txt" \
        2> "$dir/stderr.txt" \
        || result=$?

    printf '%d\n' "$result" > "$dir/exit_code.txt"

    date -u --iso-8601=seconds > "$dir/end_time.txt"

    local args=(
        "$dir"
        --mode "$mode"
        --logs "$logs"
        --errors "$errors"
        --require-periodic
    )

    if [[ "$name" == "warn-healthy" ]]; then
        args+=(--filtered "$logs")
    fi

    if [[ "$name" == "warn-saturated" ]]; then
        args+=(--require-drops)
    fi

    local accounting_result=0

    python3 -B "$RUN/tools/validate_logging_test.py" \
        "${args[@]}" \
        > "$dir/accounting-validation.txt" 2>&1 \
        || accounting_result=$?

    printf '%d\n' "$accounting_result" \
        > "$dir/accounting_exit_code.txt"

    local warning_result=0

    if [[ "$mode" == "file" ]]; then
        python3 -B \
            "$RUN/tools/validate_saturation_warnings.py" \
            "$dir" \
            > "$dir/warning-validation.txt" 2>&1 \
            || warning_result=$?

        printf '%d\n' "$warning_result" \
            > "$dir/warning_exit_code.txt"
    else
        echo "Not applicable: discard mode" \
            > "$dir/warning-validation.txt"
    fi

    local control_result=0

    python3 -B "$RUN/tools/validate_monitor_controls.py" \
        "$dir" "$name" \
        > "$dir/control-validation.txt" 2>&1 \
        || control_result=$?

    printf '%d\n' "$control_result" \
        > "$dir/control_exit_code.txt"

    echo
    echo "=== $name ==="

    tail -n 2 "$dir/accounting-validation.txt"
    tail -n 2 "$dir/warning-validation.txt"
    cat "$dir/control-validation.txt"

    custody "Completed $name: runtime=$result accounting=$accounting_result warnings=$warning_result controls=$control_result"

    if (( result != 0 ||
          accounting_result != 0 ||
          warning_result != 0 ||
          control_result != 0 )); then

        echo "FAIL" > "$dir/result.txt"
        return 1
    fi

    echo "PASS" > "$dir/result.txt"
}

SUITE_RESULT=0

run_case healthy file info info \
    4 1000 1ms 10 100ms || SUITE_RESULT=1

run_case warn-healthy file warn info \
    4 1000 1ms 10 100ms || SUITE_RESULT=1

run_case warn-saturated file warn warn \
    32 100000 0 1 20ms || SUITE_RESULT=1

run_case discard discard info info \
    4 1000 1ms 10 100ms || SUITE_RESULT=1

printf '%d\n' "$SUITE_RESULT" > "$RUN/suite_exit_code.txt"

(
    cd "$RUN"
    sha256sum -c tools.sha256
)

custody "Runtime control suite completed: exit=$SUITE_RESULT"

(
    cd "$RUN"

    find . -type f ! -path './SHA256SUMS' -print0 |
        sort -z |
        xargs -0 sha256sum > SHA256SUMS

    sha256sum -c SHA256SUMS
)

echo
echo "Evidence directory: $RUN"
echo "Suite exit code: $SUITE_RESULT"

exit "$SUITE_RESULT"
