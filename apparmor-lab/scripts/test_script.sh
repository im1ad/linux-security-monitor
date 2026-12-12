#!/bin/bash
set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TEST_DIR="$(cd -- "$SCRIPT_DIR/../tests" && pwd)"

echo "=== AppArmor execution context ==="
if [ -r /proc/self/attr/current ]; then
    cat /proc/self/attr/current
else
    echo "Could not read AppArmor execution context."
fi

echo
echo "=== Step 1: Reading the safe file (should succeed) ==="
if cat "$TEST_DIR/safe_file.txt"; then
    echo "[PASS] Safe file readable."
else
    echo "[FAIL] Safe file could not be read."
fi

echo
echo "=== Step 2: Reading the secret file (should be blocked when confined) ==="
if cat "$TEST_DIR/secret_file.txt" 2>/dev/null; then
    echo "[FAIL] Secret file was readable."
else
    echo "[PASS] Secret file access denied."
fi
