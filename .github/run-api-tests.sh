#!/usr/bin/env bash
set -euo pipefail

ci_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
report_dir=$(mktemp -d)
trap 'rm -rf -- "$report_dir"' EXIT
report=$report_dir/pytest.xml
if PYTHONPATH="$ci_dir${PYTHONPATH:+:$PYTHONPATH}" \
    uv run python -m pytest -p annotate_api_tests -o junit_family=xunit1 --junitxml="$report"; then
    exit 0
else
    test_status=$?
fi

python3 "$ci_dir/annotate_api_tests.py" "$report" || true
exit "$test_status"
