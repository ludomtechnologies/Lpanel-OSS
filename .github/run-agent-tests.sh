#!/usr/bin/env bash
set -euo pipefail

log=$(mktemp)
trap 'unlink -- "$log"' EXIT
if "$@" 2>&1 | tee "$log"; then
    exit 0
else
    status=("${PIPESTATUS[@]}")
fi
test_status=${status[0]}
if ((test_status == 0)); then
    test_status=${status[1]}
fi

annotate() {
    local title=$1 message=$2 prefix budget
    local LC_ALL=C.UTF-8
    title=${title:0:256}
    title=${title//%/%25}
    title=${title//$'\r'/%0D}
    title=${title//$'\n'/%0A}
    title=${title//:/%3A}
    title=${title//,/%2C}
    prefix="::error title=$title::"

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

declare -a failures=()
declare -A failed=()
declare -A reported=()
capture=0
line_number=0
block_start=0
block_name=
header='^---- (.+) (stdout|stderr) ----$'
failed_test='^test (.+) \.\.\. FAILED$'

# A panic can include stdout from a failing child harness. Use the last
# libtest summary to identify the failing tests and the end of their output.
read -r summary result < <(awk '
    /^failures:$/ { separator = NR }
    /^test result: FAILED\./ { summary = separator; result = NR }
    END { print summary + 0, result + 0 }
' "$log")
if ((summary > 0)); then
    mapfile -t failures < <(sed -n "$((summary + 1)),$((result - 1))s/^    //p;${result}q" "$log")
    for name in "${failures[@]}"; do
        failed["$name"]=1
    done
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
        output=$(sed -n "${first},${last}p;${last}q" "$log")
    fi
    annotate "$block_name" "${output:-Test failed without captured output.}"
    reported["$block_name"]=1
    block_name=
}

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
    if ((${#reported[@]} >= 10)); then
        exit "$test_status"
    fi
done < "$log"
line_number=$((line_number + 1))
report_block

# Abrupt harness or build failures may have no captured panic block.
for name in "${failures[@]}"; do
    if [[ ! ${reported[$name]+present} ]]; then
        annotate "$name" 'Test failed without captured output.'
        reported["$name"]=1
    fi
    if ((${#reported[@]} >= 10)); then
        break
    fi
done
if ((${#reported[@]} == 0)); then
    annotate 'cargo test failed' "$(tail -n 40 "$log")"
fi
exit "$test_status"
