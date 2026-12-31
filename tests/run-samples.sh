#!/bin/bash
# run-samples.sh - check every sample line against the rule it should fire.
#
# Run on a Wazuh manager that has the decoders and rules installed:
#   sudo ./tests/run-samples.sh tests/v8/sample_logs.txt
#
# Sample file format: a "# Rule: <id>" comment, then the line(s) it applies to.
# Each line goes to wazuh-logtest in its own session, except blocks marked
# "# Session: <name>", which run together so frequency rules can count; for
# those, the expected rule is the one the LAST line of the block fires.
set -u
file=${1:?usage: run-samples.sh <sample file>}
logtest=${WAZUH_LOGTEST:-/var/ossec/bin/wazuh-logtest}
pass=0; fail=0

# Last rule ID wazuh-logtest reports for the given input
last_rule() { "$logtest" 2>&1 | grep -E "^\s+id: '" | tail -1 | grep -oE "[0-9]+"; }

check() { # expected, input lines
    local want=$1 got
    got=$(printf "%s\n" "$2" | last_rule); got=${got:-none}
    if [ "$got" = "$want" ]; then pass=$((pass+1))
    else fail=$((fail+1)); echo "FAIL: expected $want, got ${got:-none}: $(printf '%s' "$2" | tail -1 | cut -c1-140)"; fi
}

want=""; session=""; block=""
flush() { [ -n "$block" ] && check "$want" "$block"; block=""; session=""; }
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        "# Rule: "*)    flush; want=${line#"# Rule: "}; want=${want%% *} ;;
        "# Session: "*) flush; session=${line#"# Session: "} ;;
        "#"*|"")        ;;
        *) if [ -n "$session" ]; then block=${block:+$block$'\n'}$line
           else check "$want" "$line"; fi ;;
    esac
done < "$file"
flush
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
