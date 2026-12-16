#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
export LPANEL_CI_CALLS=$fixture/calls
export PATH="$fixture:$PATH"

cat >"$fixture/cargo" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$LPANEL_CI_CALLS"

failure() {
    local selector=$1 name
    shift
    printf 'failures:\n\n'
    for name in "$@"; do
        printf '%s\npanic output for %s\n\n' "---- $name stdout ----" "$name"
        if [[ $name == ops::read ]]; then
            printf 'error: test failed, to rerun pass `-p child --lib`\n'
            printf 'error: 1 target failed:\n    `-p child --lib`\n'
        fi
    done
    printf 'failures:\n'
    printf '    %s\n' "$@"
    printf 'test result: FAILED. 0 passed; %s failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n' "$#"
    printf 'error: test failed, to rerun pass `%s`\n' "$selector"
}

if [[ "$*" == 'test --locked --no-fail-fast' ]]; then
    case $LPANEL_CI_MODE in
        pass) exit 0 ;;
        build)
            printf 'error: could not compile lpanel-agent\n'
            exit 101 ;;
    esac
    failure '-p lpanel-agent --lib' ops::write ops::read
    if [[ $LPANEL_CI_MODE == crash ]]; then
        printf 'error: test failed, to rerun pass `-p lpanel-agent --test socket`\n'
        second='-p lpanel-agent --test socket'
    else
        failure '-p lpanel-node --bin lpanel-node' ops::write
        second='-p lpanel-node --bin lpanel-node'
    fi
    printf 'error: 2 targets failed:\n    `-p lpanel-agent --lib`\n    `%s`\n' "$second"
    exit 101
fi

case "$*" in
    'test --locked -p lpanel-agent --lib -- ops::write ops::read --exact')
        if [[ $LPANEL_CI_MODE == persistent ]]; then
            exit 101
        fi
        passed=2 ;;
    'test --locked -p lpanel-node --bin lpanel-node -- ops::write --exact')
        passed=1 ;;
    *) exit 99 ;;
esac
if [[ $LPANEL_CI_MODE == empty ]]; then
    passed=0
fi
printf 'test result: ok. %s passed; 0 failed; 0 ignored; 0 measured; 10 filtered out; finished in 0.00s\n' "$passed"
STUB

cat >"$fixture/uv" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '<%s>' "$@" >>"$LPANEL_CI_CALLS"
printf '\n' >>"$LPANEL_CI_CALLS"
[[ "$1 $2 $3 $4" == 'run python -m pytest' ]]
node='tests/test_example.py::test_flake[25% ready]'
for arg in "$@"; do
    if [[ $arg == --junitxml=* ]]; then
        report=${arg#*=}
    fi
done

result='<failure message="first failure"/>'
if [[ "$*" == *' --lf '* ]]; then
    [[ "${*: -4}" == "--lf --lfnf=none -- $node" ]]
    [[ -f "${report%/*}/cache-first-run" ]]
    case $LPANEL_CI_MODE in
        persistent) result='<failure message="retry failure"/>' ;;
        empty) result='<skipped/>' ;;
        *) result='' ;;
    esac
else
    case $LPANEL_CI_MODE in
        pass) exit 0 ;;
        build) exit 1 ;;
        collection)
            printf '<testsuite><testcase file="tests/test_example.py"><error message="cannot import"/></testcase></testsuite>\n' >"$report"
            exit 1 ;;
    esac
    touch "${report%/*}/cache-first-run"
fi

printf '<testsuite><testcase><properties><property name="lpanel_nodeid" value="%s"/></properties>%s</testcase></testsuite>\n' "$node" "$result" >"$report"
[[ $result != '<failure '* ]]
STUB
chmod +x "$fixture/cargo" "$fixture/uv"

exercise() {
    local wrapper=$1 mode=$2 want_status=$3 want_calls=$4 status=0
    shift 4
    : >"$LPANEL_CI_CALLS"
    LPANEL_CI_MODE=$mode bash "$root/.github/run-$wrapper-tests.sh" "$@" >"$fixture/output" 2>&1 || status=$?
    if [[ $status != "$want_status" ]] || [[ $(wc -l <"$LPANEL_CI_CALLS") != "$want_calls" ]]; then
        cat "$LPANEL_CI_CALLS" "$fixture/output" >&2
        printf 'Unexpected result for %s in %s mode (exit %s)\n' "$wrapper" "$mode" "$status" >&2
        exit 1
    fi
    if [[ $mode == flaky ]]; then
        grep -Fq '::warning title=FLAKY::' "$fixture/output"
    elif grep -q '^::warning ' "$fixture/output"; then
        cat "$fixture/output" >&2
        exit 1
    fi
    if ((want_status != 0)); then
        grep -q '^::error ' "$fixture/output"
    elif grep -q '^::error ' "$fixture/output"; then
        cat "$fixture/output" >&2
        exit 1
    fi
}

exercise agent pass 0 1 cargo test --locked
exercise agent flaky 0 3 cargo test --locked
grep -Fq '::warning title=FLAKY::ops::write%0Aops::read%0Aops::write' "$fixture/output"
exercise agent persistent 101 3 cargo test --locked
grep -Fq '::error title=ops%3A%3Aread::panic output for ops::read' "$fixture/output"
exercise agent build 101 1 cargo test --locked
exercise agent crash 101 1 cargo test --locked
exercise agent empty 101 3 cargo test --locked

exercise api pass 0 1
exercise api flaky 0 2
grep -Fq '::warning title=FLAKY::tests/test_example.py::test_flake[25%25 ready]' "$fixture/output"
exercise api persistent 1 2
grep -Fq '::error title=tests/test_example.py%3A%3Atest_flake[25%25 ready]::first failure' "$fixture/output"
exercise api build 1 1
exercise api collection 1 1
exercise api empty 1 2
