#!/bin/bash
# Shared baseline functions - Version 3.0

set -euo pipefail

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${CONFIG_FILE:-$LIB_DIR/../config/config.conf}"

if [[ -f "$CONFIG_FILE" ]]; then
    source "$CONFIG_FILE"
fi

HISTORY_DAYS="${HISTORY_DAYS:-90}"
COLOR_OUTPUT="${COLOR_OUTPUT:-true}"
VERBOSE="${VERBOSE:-false}"
BASE_DIR="${BASE_DIR:-/var/lib/security-monitor}"

if [[ "$COLOR_OUTPUT" == "true" && -t 1 ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    NC='\033[0m'
else
    RED=''
    GREEN=''
    YELLOW=''
    BLUE=''
    NC=''
fi

init_baseline() {
    local module="$1"
    local base_dir="${BASE_DIR}/baselines/$module"

    mkdir -p "$base_dir/history" "$base_dir/diffs"
    printf '%s\n' "$base_dir"
}

compare_baseline() {
    local base_dir="$1"
    local current="$2"
    local previous="$3"
    local module_name="${4:-$(basename "$base_dir")}"
    local timestamp

    timestamp=$(date +"%Y-%m-%d_%H-%M-%S_%N")

    if [[ ! -f "$current" ]]; then
        echo "ERROR: Current snapshot does not exist: $current" >&2
        return 2
    fi

    {
        echo "# Hostname: $(hostname)"
        echo "# Kernel: $(uname -r)"
        echo "# Distribution: $(lsb_release -ds 2>/dev/null || echo 'Unknown')"
        echo "# User: ${SUDO_USER:-${USER:-unknown}}"
        echo "# Module: $module_name"
        echo "# ---"
        cat "$current"
    } > "${current}.tmp"

    mv -- "${current}.tmp" "$current"

    if [[ ! -f "$previous" ]]; then
        cp -- "$current" "$previous"
        echo -e "${GREEN}Initial baseline created for $module_name${NC}"
        echo "Stored at: $previous"
        return 0
    fi

    local previous_compare current_compare
    local diff_file diff_status

    previous_compare=$(mktemp)
    current_compare=$(mktemp)

    # Ignore changing host/kernel metadata when comparing snapshots.
    if grep -q '^# ---$' "$previous"; then
        awk 'found {print} /^# ---$/ {found=1}' \
            "$previous" > "$previous_compare"
    else
        cp -- "$previous" "$previous_compare"
    fi

    if grep -q '^# ---$' "$current"; then
        awk 'found {print} /^# ---$/ {found=1}' \
            "$current" > "$current_compare"
    else
        cp -- "$current" "$current_compare"
    fi

    diff_file="$base_dir/diffs/${timestamp}.diff"

    if diff -u \
        --label "previous:$module_name" \
        --label "current:$module_name" \
        "$previous_compare" "$current_compare" \
        > "$diff_file"; then
        diff_status=0
    else
        diff_status=$?
    fi

    rm -f -- "$previous_compare" "$current_compare"

    if [[ "$diff_status" -eq 0 ]]; then
        rm -f -- "$diff_file"
        echo -e "${GREEN}No changes in $module_name${NC}"
        return 0
    fi

    if [[ "$diff_status" -ne 1 ]]; then
        rm -f -- "$diff_file"
        echo "ERROR: diff failed for $module_name (status $diff_status)" >&2
        return 2
    fi

    echo -e "${YELLOW}Changes detected in $module_name${NC}"
    echo

    while IFS= read -r line || [[ -n "$line" ]]; do
        case "$line" in
            "---"*|"+++"*)
                printf '%b\n' "${BLUE}${line}${NC}"
                ;;
            "+"*)
                printf '%b\n' "${GREEN}${line}${NC}"
                ;;
            "-"*)
                printf '%b\n' "${RED}${line}${NC}"
                ;;
            *)
                printf '%s\n' "$line"
                ;;
        esac
    done < "$diff_file"

    local added removed

    added=$(awk '
        /^\+/ && !/^\+\+\+/ {n++}
        END {print n+0}
    ' "$diff_file")

    removed=$(awk '
        /^-/ && !/^---/ {n++}
        END {print n+0}
    ' "$diff_file")

    echo
    echo "--- Summary ---"
    echo "Added lines:   $added"
    echo "Removed lines: $removed"
    echo "Diff saved: $diff_file"

    find "$base_dir/history" -type f \
        -mtime +"$HISTORY_DAYS" -delete 2>/dev/null || true

    find "$base_dir/diffs" -type f \
        -mtime +"$HISTORY_DAYS" -delete 2>/dev/null || true

    return 1
}

rotate_baseline() {
    local base_dir="$1"
    local current="$2"
    local previous="$3"
    local accept="${4:-false}"
    local timestamp
    local staged

    if [[ "$accept" != "true" ]]; then
        echo "Baseline NOT updated."
        return 0
    fi

    if [[ ! -f "$current" ]]; then
        echo "ERROR: Current snapshot does not exist." >&2
        return 1
    fi

    mkdir -p "$base_dir/history"

    timestamp=$(date +"%Y-%m-%d_%H-%M-%S_%N")

    staged=$(mktemp "${previous}.new.XXXXXX")

    if ! cp -- "$current" "$staged"; then
        rm -f -- "$staged"
        echo "ERROR: Could not stage new baseline." >&2
        return 1
    fi

    # Preserve the previous trusted baseline before replacing it.
    if [[ -f "$previous" ]]; then
        if ! cp -p -- "$previous" \
            "$base_dir/history/${timestamp}.txt"; then
            rm -f -- "$staged"
            echo "ERROR: Could not archive previous baseline." >&2
            return 1
        fi
    fi

    if ! mv -f -- "$staged" "$previous"; then
        rm -f -- "$staged"
        echo "ERROR: Could not install new baseline." >&2
        return 1
    fi

    echo -e "${GREEN}Baseline updated for $(basename "$base_dir")${NC}"
    echo "Previous baseline archived in: $base_dir/history/"
}
