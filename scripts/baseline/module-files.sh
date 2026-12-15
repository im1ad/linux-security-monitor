#!/bin/bash
# Module-file integrity baseline: hash + metadata of loaded module files
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../../lib/baseline.sh"

if [[ "$EUID" -ne 0 ]]; then echo "ERROR: Run with sudo." >&2; exit 2; fi

MODULE_NAME="module-files"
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

# Hash + metadata of each loaded module's on-disk file
while read -r mod; do
    path=$(modinfo -n "$mod" 2>/dev/null) || continue
    [[ -f "$path" ]] || continue
    hash=$(sha256sum "$path" | awk '{print $1}')
    meta=$(stat -c '%a %U:%G %s' "$path")
    printf '%s %s %s\n' "$hash" "$meta" "$path"
done < <(awk '{print $1}' /proc/modules | sort) | sort > "$TMP"
mv -- "$TMP" "$CURRENT"

if [[ ! -f "$PREVIOUS" ]]; then
    if [[ "$ACCEPT" != true ]]; then
        echo "ERROR: No trusted module-file baseline exists." >&2
        echo "Review, then run: sudo $0 --accept" >&2
        exit 2
    fi
fi

if compare_baseline "$MODULE_DIR" "$CURRENT" "$PREVIOUS" "$MODULE_NAME"; then
    RESULT=0
else
    RESULT=$?
fi

case "$RESULT" in
    0) echo "Module-file baseline clean."; exit 0 ;;
    1) if [[ "$ACCEPT" == true ]]; then
           rotate_baseline "$MODULE_DIR" "$CURRENT" "$PREVIOUS" true; exit 0
       else
           echo "Module-file drift detected. Review, then --accept."; exit 1
       fi ;;
    *) echo "ERROR: comparison failed."; exit 2 ;;
esac
