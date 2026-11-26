#!/usr/bin/env bash
# Regression test suite for force_call.py.
# Run from the test/ directory: ./test.sh
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL="$SCRIPT_DIR/../force_call.py"
cd "$SCRIPT_DIR"

pass=0
fail=0

check() {
    local name="$1"
    local expected="$2"
    local output="$3"

    if echo "$output" | grep -qF "$expected"; then
        echo "[PASS] $name"
        pass=$((pass + 1))
    else
        echo "[FAIL] $name (expected to find: '$expected')"
        echo "       --- actual output ---"
        echo "$output" | sed 's/^/       /'
        fail=$((fail + 1))
    fi
}

echo "Building test binaries..."
make -s clean all

echo
echo "=== Running tests ==="

out=$(python3 "$TOOL" ./sample_nopie --function hidden_win --args 42 2>&1)
check "non-PIE, integer argument" "WIN CALLED with code=42" "$out"

out=$(python3 "$TOOL" ./sample_nopie --function hidden_shell --args "/bin/sh" 2>&1)
check "non-PIE, string argument" "SHELL CALLED with cmd=/bin/sh" "$out"

out=$(python3 "$TOOL" ./sample_pie --function hidden_win --args 99 2>&1)
check "PIE binary" "WIN CALLED with code=99" "$out"

out=$(python3 "$TOOL" ./sample_nopie --function hidden_win --args 7 --break-at main 2>&1)
check "--break-at main" "WIN CALLED with code=7" "$out"

addr=$(nm ./sample_nopie | awk '/ hidden_win$/ {print $1}')
out=$(python3 "$TOOL" ./sample_nopie --address "0x$addr" --args 1234 2>&1)
check "--address direct" "WIN CALLED with code=1234" "$out"

out=$(python3 "$TOOL" ./sample_pie --function hidden_shell --args "/bin/sh" --break-at main 2>&1)
check "PIE + string argument + --break-at main" "SHELL CALLED with cmd=/bin/sh" "$out"

win_addr=$(nm ./sample_nopie | awk '/ hidden_win$/ {print $1}')
out=$(python3 "$TOOL" ./sample_stripped --address "0x$win_addr" --args 555 2>&1)
check "stripped binary, --address only" "WIN CALLED with code=555" "$out"

out=$(python3 "$TOOL" ./sample_stripped --function hidden_win --args 1 2>&1)
check "stripped binary, --function should fail gracefully" "could not resolve symbol" "$out"

echo
echo "=== $pass passed, $fail failed ==="
[ "$fail" -eq 0 ]
