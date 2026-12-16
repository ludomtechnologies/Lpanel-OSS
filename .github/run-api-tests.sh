#!/usr/bin/env bash
set -euo pipefail

ci_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
report_dir=$(mktemp -d)
trap 'rm -rf -- "$report_dir"' EXIT
report=$report_dir/pytest.xml
retry_report=$report_dir/retry.xml
annotator=$ci_dir/annotate_api_tests.py

run_tests() {
    local output=$1
    shift
    PYTHONPATH="$ci_dir${PYTHONPATH:+:$PYTHONPATH}" \
        uv run python -m pytest -p annotate_api_tests -o junit_family=xunit1 \
        -o "cache_dir=$report_dir/cache" --junitxml="$output" "$@"
}

if run_tests "$report"; then
    exit 0
else
    test_status=$?
fi

# Exit 1 is pytest's test-failure status. Collection and runner errors
# should fail immediately, and the fresh cache contains only this run's failures.
if ((test_status == 1)) &&
    python3 "$annotator" "$report" --failed-ids >"$report_dir/failed"; then
    mapfile -d '' -t failed <"$report_dir/failed"
    if run_tests "$retry_report" --lf --lfnf=none -- "${failed[@]}" &&
        python3 "$annotator" "$report" --verify-retry "$retry_report"; then
        exit 0
    fi
fi

python3 "$annotator" "$report" || true
exit "$test_status"
