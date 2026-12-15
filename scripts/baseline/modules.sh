#!/bin/bash
# Kernel module inventory baseline (names only) - shared engine
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../../lib/baseline.sh"

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Run with sudo." >&2; exit 2
fi

MODULE_NAME="kernel-modules"
ACCEPT=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --accept) ACCEPT=true ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

MODULE_DIR=$(init_baseline "$MODULE_NAME")
PREVIOUS="$MODULE_DIR/previous.txt"
CURRENT="$MODULE_DIR/current.txt"
TMP=$(mktemp "$MODULE_DIR/current.XXXXXX")
cleanup() { rm -f -- "$TMP" "$CURRENT"; }
trap cleanup EXIT

# Names only; refcounts are noise
awk '{print $1}' /proc/modules | sort > "$TMP"
mv -- "$TMP" "$CURRENT"

# Require explicit approval for initial baseline creation.
if [[ ! -f "$PREVIOUS" ]]; then
    if [[ "$ACCEPT" != true ]]; then
        echo "ERROR: No trusted kernel-module baseline exists." >&2
        echo "Review the current inventory, then run: sudo $0 --accept" >&2
        exit 2
    fi
fi

if compare_baseline "$MODULE_DIR" "$CURRENT" "$PREVIOUS" "$MODULE_NAME"; then
    RESULT=0
else
    RESULT=$?
fi

case "$RESULT" in
    0) echo "Kernel module baseline clean."; exit 0 ;;
    1) if [[ "$ACCEPT" == true ]]; then
           rotate_baseline "$MODULE_DIR" "$CURRENT" "$PREVIOUS" true; exit 0
       else
           echo "Module drift detected. Review, then --accept."; exit 1
       fi ;;
    *) echo "ERROR: comparison failed."; exit 2 ;;
esac
