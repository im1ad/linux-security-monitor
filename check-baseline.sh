
#!/usr/bin/env bash

# ==========================================================
# Linux Security Monitor
# SUID/SGID and File Capabilities Baseline Checker
# ==========================================================

set -u
set -o pipefail

BASE="$HOME/linux-security-monitor/baselines"

SUID_BASE="$BASE/suid-sgid.baseline"
CAP_BASE="$BASE/file-capabilities.baseline"

TMP=$(mktemp -d) || {
    echo "ERROR: Could not create temporary directory."
    exit 1
}

cleanup() {
    rm -rf "$TMP"
}

trap cleanup EXIT

# ----------------------------------------------------------
# Prepare workspace
# ----------------------------------------------------------

mkdir -p "$BASE" || {
    echo "ERROR: Could not create baseline directory."
    exit 1
}

echo "=========================================================="
echo "          LINUX SECURITY BASELINE MONITOR"
echo "=========================================================="
echo "Date: $(date)"
echo "Host: $(hostname)"
echo

# ----------------------------------------------------------
# 1. Collect SUID/SGID inventory
# ----------------------------------------------------------

echo "[1/4] Collecting SUID/SGID inventory..."

if ! sudo find / -xdev -type f \
    \( -perm -4000 -o -perm -2000 \) \
    -printf '%m %u:%g %p\n' 2>/dev/null |
    sort > "$TMP/suid"; then

    echo "ERROR: SUID/SGID collection failed."
    exit 1
fi

SUID_COUNT=$(wc -l < "$TMP/suid")

echo "SUID/SGID files found: $SUID_COUNT"
echo

# ----------------------------------------------------------
# 2. Collect Linux file capabilities
# ----------------------------------------------------------

echo "[2/4] Collecting file capabilities..."

if ! sudo getcap -r / 2>/dev/null |
    sort > "$TMP/caps"; then

    echo "ERROR: File capability collection failed."
    exit 1
fi

CAP_COUNT=$(wc -l < "$TMP/caps")

echo "Files with capabilities found: $CAP_COUNT"
echo

# ----------------------------------------------------------
# 3. Initialize baselines if missing
# ----------------------------------------------------------

echo "[3/4] Checking baseline files..."

if [[ ! -f "$SUID_BASE" || ! -f "$CAP_BASE" ]]; then

    echo "Baseline initialization required."

    if [[ ! -f "$SUID_BASE" ]]; then
        cp "$TMP/suid" "$SUID_BASE" || exit 1
        echo "Created SUID/SGID baseline."
    fi

    if [[ ! -f "$CAP_BASE" ]]; then
        cp "$TMP/caps" "$CAP_BASE" || exit 1
        echo "Created capabilities baseline."
    fi

    echo
    echo "Initial baseline created successfully."
    echo "Run the script again to check for changes."
    exit 0
fi

# ----------------------------------------------------------
# 4. Compare current state against baselines
# ----------------------------------------------------------

echo "[4/4] Comparing current state with baselines..."
echo

CHANGES=0

# ----------------------------------------------------------
# SUID/SGID comparison
# ----------------------------------------------------------

echo "=========================================================="
echo "              SUID/SGID CHANGE REPORT"
echo "=========================================================="

if diff -u "$SUID_BASE" "$TMP/suid"; then
    echo "No SUID/SGID changes detected."
else
    CHANGES=1
fi

echo

# ----------------------------------------------------------
# Capabilities comparison
# ----------------------------------------------------------

echo "=========================================================="
echo "            FILE CAPABILITIES CHANGE REPORT"
echo "=========================================================="

if diff -u "$CAP_BASE" "$TMP/caps"; then
    echo "No file capability changes detected."
else
    CHANGES=1
fi

echo

# ----------------------------------------------------------
# Final status
# ----------------------------------------------------------

echo "=========================================================="
echo "                  FINAL SUMMARY"
echo "=========================================================="

echo "SUID/SGID files: $SUID_COUNT"
echo "Capability files: $CAP_COUNT"

if [[ "$CHANGES" -eq 0 ]]; then
    echo "STATUS: No differences detected."
else
    echo "STATUS: CHANGES DETECTED."
    echo "Review the differences before updating baselines."
fi

echo
echo "Baseline directory: $BASE"
echo "Monitoring completed: $(date)"
echo "=========================================================="

exit 0
