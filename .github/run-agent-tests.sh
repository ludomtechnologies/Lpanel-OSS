#!/usr/bin/env bash
set -euo pipefail

log_dir=$(mktemp -d)
trap 'rm -rf -- "$log_dir"' EXIT
log=$log_dir/initial
# Complete the whole workspace before retrying individual failures.
if "$@" --no-fail-fast 2>&1 | tee "$log"; then
    exit 0
else
    status=("${PIPESTATUS[@]}")
fi
test_status=${status[0]}
if ((test_status == 0)); then
    test_status=${status[1]}
fi

annotate() {
    local title=$1 message=$2 level=${3:-error} prefix budget
    local LC_ALL=C.UTF-8
    title=${title:0:256}
    title=${title//%/%25}
    title=${title//$'\r'/%0D}
    title=${title//$'\n'/%0A}
    title=${title//:/%3A}
    title=${title//,/%2C}
    prefix="::$level title=$title::"

    # Count bytes after escaping, including the command prefix and newline.
    LC_ALL=C
    message=${message//%/%25}
    message=${message//$'\r'/%0D}
    message=${message//$'\n'/%0A}
    budget=$((3998 - ${#prefix}))
    if ((${#message} > budget)); then
        message=${message: -budget}
        while [[ $message == [$'\x80'-$'\xbf']* ]]; do
            message=${message:1}
        done
    fi
    printf '\n%s%s\n' "$prefix" "$message"
}

failures=()
header='^---- (.+) (stdout|stderr) ----$'
failed_test='^test (.+) \.\.\. FAILED$'

read_failures() {
    # A panic can include stdout from a failing child harness. Use the last
    # libtest summary in this target to identify the failing tests.
    read -r summary result failed_count < <(awk '
        /^failures:$/ { separator = NR }
        /^test result: FAILED\. [0-9]+ passed; [0-9]+ failed;/ {
            summary = separator; result = NR; count = $6
        }
        END { print summary + 0, result + 0, count + 0 }
    ' "$target_log")
    failures=()
    if ((summary > 0 && result > summary + 1)); then
        mapfile -t failures < <(sed -n "$((summary + 1)),$((result - 1))s/^    \(..*\)$/\1/p;${result}q" "$target_log")
    fi
}

# Use Cargo's final target list so a panic quoting a child Cargo run
# cannot add targets to the retry. The last hint marks each target's report.
mapfile -t target_report < <(awk '
    /^error: (doc)?test failed, to rerun pass `[^`]+`$/ {
        split($0, field, "`"); hint[field[2]] = NR
    }
    /^error: [0-9]+ targets? failed:$/ {
        expected = $2; count = 0; collecting = 1; next
    }
    collecting && /^    `[^`]+`$/ {
        split($0, field, "`"); target[++count] = field[2]; next
    }
    { collecting = 0 }
    END {
        print expected + 0
        for (i = 1; i <= count; i++) {
            if (hint[target[i]] > previous) {
                print hint[target[i]], target[i]
                previous = hint[target[i]]
            }
        }
    }
' "$log")
total_targets=${target_report[0]}
target_errors=("${target_report[@]:1}")
target_selector='^(-p [a-zA-Z0-9_-]+ )?(--lib|--doc|--(bin|test|example|bench) [a-zA-Z0-9_-]+)$'
start=1
retryable=0
if ((status[0] == 101 && status[1] == 0 && total_targets > 0 &&
     total_targets == ${#target_errors[@]})); then
    retryable=1
fi
for index in "${!target_errors[@]}"; do
    read -r end selector <<<"${target_errors[index]}"
    target_log=$log_dir/target.$index
    sed -n "${start},${end}p;${end}q" "$log" >"$target_log"
    start=$((end + 1))
    read_failures
    if [[ ! $selector =~ $target_selector ]] ||
        ((failed_count == 0 || failed_count != ${#failures[@]})); then
        retryable=0
    fi
done

if ((retryable)); then
    retry_passed=1
    flaky=()
    for index in "${!target_errors[@]}"; do
        read -r -a target <<<"${target_errors[index]#* }"
        target_log=$log_dir/target.$index
        read_failures
        filters=(--exact)
        # Rustdoc matches against a different name before adding the line
        # number to its display name. Its full display name works as a filter.
        if [[ ${target[-1]} == --doc ]]; then
            filters=()
        fi
        if "$@" "${target[@]}" -- "${failures[@]}" "${filters[@]}" 2>&1 | tee "$log_dir/retry" &&
            grep -Eq "^test result: ok\. ${#failures[@]} passed; 0 failed; 0 ignored;" "$log_dir/retry"; then
            flaky+=("${failures[@]}")
        else
            retry_passed=0
        fi
    done
    if ((retry_passed)); then
        annotate FLAKY "$(printf '%s\n' "${flaky[@]}")" warning
        exit 0
    fi
fi

report_block() {
    if [[ -z $block_name ]]; then
        return
    fi
    if [[ ${reported[$block_name]+present} ]]; then
        block_name=
        return
    fi
    local first=$((line_number - 40)) last=$((line_number - 1)) output=
    if ((first < block_start)); then
        first=$block_start
    fi
    if ((first <= last)); then
        output=$(sed -n "${first},${last}p;${last}q" "$target_log")
    fi
    annotate "$block_name" "${output:-Test failed without captured output.}"
    reported["$block_name"]=1
    annotations=$((annotations + 1))
    block_name=
}

report_failures() {
    local capture=0 line_number=0 block_start=0 block_name='' line name
    local -A failed=() reported=()
    read_failures
    for name in "${failures[@]}"; do
        failed["$name"]=1
    done
    while IFS= read -r line || [[ -n $line ]]; do
        line_number=$((line_number + 1))
        if ((line_number == summary)); then
            report_block
            break
        elif [[ $line == failures: ]]; then
            capture=1
        elif ((capture)) && [[ $line =~ $header ]]; then
            name=${BASH_REMATCH[1]}
            if [[ $name != "$block_name" ]] && { ((summary == 0)) || [[ ${failed[$name]+present} ]]; }; then
                report_block
                block_name=$name
                block_start=$((line_number + 1))
            fi
        elif ((summary == 0 && capture == 0)) && [[ $line =~ $failed_test ]]; then
            failures+=("${BASH_REMATCH[1]}")
        fi
        if ((annotations >= 10)); then
            exit "$test_status"
        fi
    done < "$target_log"
    line_number=$((line_number + 1))
    report_block

    # Abrupt harness failures may have no captured panic block.
    for name in "${failures[@]}"; do
        if ((annotations >= 10)); then
            exit "$test_status"
        fi
        if [[ ! ${reported[$name]+present} ]]; then
            annotate "$name" 'Test failed without captured output.'
            reported["$name"]=1
            annotations=$((annotations + 1))
        fi
    done
}

annotations=0
for index in "${!target_errors[@]}"; do
    target_log=$log_dir/target.$index
    previous_annotations=$annotations
    report_failures
    if ((annotations == previous_annotations)); then
        annotate 'cargo test failed' "$(tail -n 40 "$target_log")"
        annotations=$((annotations + 1))
    fi
    if ((annotations >= 10)); then
        exit "$test_status"
    fi
done
if ((annotations == 0)); then
    target_log=$log
    report_failures
fi
if ((annotations == 0)); then
    annotate 'cargo test failed' "$(tail -n 40 "$log")"
fi
exit "$test_status"
