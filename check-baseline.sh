#!/usr/bin/env bash

# ==========================================================
# Linux Security Monitor
# SUID/SGID and File Capabilities Baseline Checker
# ==========================================================

set -uo pipefail
umask 077

BASE="/var/lib/security-monitor/baselines"
SUID_BASE="$BASE/suid-sgid.baseline"
CAP_BASE="$BASE/file-capabilities.baseline"

# Require root for complete system-wide collection and baseline access.
if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Run this script with sudo."
    echo "Usage: sudo $0 [--init]"
    exit 2
fi

# Only the explicit initialization option is accepted.
INIT=false
if [[ $# -gt 1 ]]; then
    echo "Usage: sudo $0 [--init]" >&2
    exit 2
fi

if [[ $# -eq 1 ]]; then
    if [[ "$1" == "--init" ]]; then
        INIT=true
    else
        echo "Unknown argument: $1" >&2
        echo "Usage: sudo $0 [--init]" >&2
        exit 2
    fi
fi

# Do not create or repair the protected baseline store automatically.
if [[ ! -d "$BASE" || -L "$BASE" ]]; then
    echo "ERROR: Baseline directory is missing or invalid: $BASE" >&2
    exit 2
fi

if [[ "$(stat -c '%U' "$BASE")" != "root" ]]; then
    echo "ERROR: Baseline directory is not owned by root." >&2
    exit 2
fi

TMP=$(mktemp -d) || {
    echo "ERROR: Could not create temporary directory." >&2
    exit 2
}

cleanup() {
    rm -rf -- "$TMP"
}
trap cleanup EXIT

echo "=========================================================="
echo "          LINUX SECURITY BASELINE MONITOR"
echo "=========================================================="
echo "Date: $(date)"
echo "Host: $(hostname)"
echo "Baseline directory: $BASE"
echo

# ----------------------------------------------------------
# 1. Collect SUID/SGID inventory
# ----------------------------------------------------------

echo "[1/4] Collecting SUID/SGID inventory..."

if ! find / -xdev -type f \
    \( -perm -4000 -o -perm -2000 \) \
    -printf '%m %u:%g %p\n' 2>/dev/null |
    sort > "$TMP/suid"; then
    echo "ERROR: SUID/SGID collection failed." >&2
    exit 2
fi

SUID_COUNT=$(wc -l < "$TMP/suid")
echo "SUID/SGID files found: $SUID_COUNT"
echo

# ----------------------------------------------------------
# 2. Collect file capabilities
# ----------------------------------------------------------

echo "[2/4] Collecting file capabilities..."

if ! command -v getcap >/dev/null 2>&1; then
    echo "ERROR: getcap is not installed." >&2
    exit 2
fi

if ! getcap -r / 2>/dev/null | sort > "$TMP/caps"; then
    echo "ERROR: File capability collection failed." >&2
    exit 2
fi

CAP_COUNT=$(wc -l < "$TMP/caps")
echo "Files with capabilities found: $CAP_COUNT"
echo

# ----------------------------------------------------------
# 3. Check baseline availability
# ----------------------------------------------------------

echo "[3/4] Checking baseline files..."

SUID_EXISTS=false
CAP_EXISTS=false

[[ -f "$SUID_BASE" && ! -L "$SUID_BASE" ]] && SUID_EXISTS=true
[[ -f "$CAP_BASE" && ! -L "$CAP_BASE" ]] && CAP_EXISTS=true

if [[ "$SUID_EXISTS" == false && "$CAP_EXISTS" == false ]]; then
    if [[ "$INIT" != true ]]; then
        echo "ERROR: Both baselines are missing."
        echo "To create initial baselines intentionally, run:"
        echo "sudo $0 --init"
        exit 2
    fi

    STAGE=$(mktemp -d "$BASE/.baseline-init.XXXXXX") || {
        echo "ERROR: Could not create initialization workspace." >&2
        exit 2
    }

    if ! cp -- "$TMP/suid" "$STAGE/suid-sgid.baseline" ||
       ! cp -- "$TMP/caps" "$STAGE/file-capabilities.baseline"; then
        rm -rf -- "$STAGE"
        echo "ERROR: Could not stage initial baselines." >&2
        exit 2
    fi

           if ! chmod 600 "$STAGE/suid-sgid.baseline" \
        if ! chmod 600 "$STAGE/suid-sgid.baseline" \
                   "$STAGE/file-capabilities.baseline"; then
        rm -rf -- "$STAGE"
        echo "ERROR: Could not secure staged baselines." >&2
        exit 2
    fi

    if ! mv -- "$STAGE/suid-sgid.baseline" "$SUID_BASE"; then
        rm -rf -- "$STAGE"
        echo "ERROR: Could not install SUID/SGID baseline." >&2
        exit 2
    fi

    if ! mv -- "$STAGE/file-capabilities.baseline" "$CAP_BASE"; then
        rm -f -- "$SUID_BASE"
        rm -rf -- "$STAGE"
        echo "ERROR: Could not install capabilities baseline." >&2
        exit 2
    fi

    if ! rmdir "$STAGE"; then
        echo "WARNING: Could not remove initialization workspace." >&2
    fi


    echo "Initial baselines created."
    echo "Run the script again without --init to check for changes."
    exit 0
fi

if [[ "$SUID_EXISTS" == false || "$CAP_EXISTS" == false ]]; then
    echo "ERROR: Only one baseline exists."
    echo "Refusing to initialize or compare an incomplete baseline set."
    exit 2
fi

for baseline in "$SUID_BASE" "$CAP_BASE"; do
    if [[ "$(stat -c '%U' "$baseline")" != "root" ]]; then
        echo "ERROR: Baseline is not owned by root: $baseline" >&2
        exit 2
    fi
done

if [[ "$INIT" == true ]]; then
    echo "ERROR: Baselines already exist. --init will not overwrite them."
    exit 2
fi

# ----------------------------------------------------------
# 4. Compare current state against trusted baselines
# ----------------------------------------------------------

compare_inventory() {
    local label="$1"
    local baseline="$2"
    local current="$3"
    local status

    echo "=========================================================="
    echo "$label CHANGE REPORT"
    echo "=========================================================="

    if diff -u "$baseline" "$current"; then
        echo "No changes detected."
        return 0
    else
        status=$?
    fi

    case "$status" in
        1)
            echo "CHANGES DETECTED."
            return 1
            ;;
        *)
            echo "ERROR: diff failed with status $status." >&2
            return 2
            ;;
    esac
}

echo "[4/4] Comparing current state with baselines..."
echo

CHANGES=0
ERRORS=0

if compare_inventory "SUID/SGID" "$SUID_BASE" "$TMP/suid"; then
    :
else
    status=$?
    [[ "$status" -eq 1 ]] && CHANGES=1
    [[ "$status" -eq 2 ]] && ERRORS=1
fi

echo

if compare_inventory "FILE CAPABILITIES" "$CAP_BASE" "$TMP/caps"; then
    :
else
    status=$?
    [[ "$status" -eq 1 ]] && CHANGES=1
    [[ "$status" -eq 2 ]] && ERRORS=1
fi

echo
echo "=========================================================="
echo "                  FINAL SUMMARY"
echo "=========================================================="
echo "SUID/SGID files: $SUID_COUNT"
echo "Capability files: $CAP_COUNT"

if [[ "$ERRORS" -eq 1 ]]; then
    echo "STATUS: ERROR — comparison incomplete."
    exit 2
elif [[ "$CHANGES" -eq 1 ]]; then
    echo "STATUS: CHANGES DETECTED."
    echo "Review the differences before updating baselines."
    exit 1
else
    echo "STATUS: No differences detected."
    exit 0
fi
