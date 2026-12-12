#!/bin/bash
# Cron Baseline Module - Version 3.0

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../../lib/baseline.sh"

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Run this script with sudo."
    echo "Usage: sudo $0 [--accept]"
    exit 2
fi

MODULE_NAME="cron"
ORIGINAL_USER="${SUDO_USER:-${USER:-root}}"

ACCEPT=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --accept)
            ACCEPT=true
            ;;
        *)
            echo "Unknown argument: $1"
            exit 2
            ;;
    esac
    shift
done

MODULE_DIR=$(init_baseline "$MODULE_NAME")
PREVIOUS="$MODULE_DIR/previous.txt"
CURRENT="$MODULE_DIR/current.txt"

TMP=$(mktemp "$MODULE_DIR/current.XXXXXX")

cleanup() {
    rm -f -- "$TMP" "$CURRENT"
}

trap cleanup EXIT

normalize_cron() {
    sed \
        -e '/^[[:space:]]*#/d' \
        -e '/^[[:space:]]*$/d' \
        -e 's/[[:space:]]\+/ /g' \
        -e 's/^ //' \
        -e 's/ $//'
}

collect_crontab() {
    local account="$1"
    local output

    if output=$(crontab -u "$account" -l 2>&1); then
        if [[ -n "$output" ]]; then
            printf '%s\n' "$output" | normalize_cron
        fi
    else
        case "$output" in
            *"no crontab for"*|*"has no crontab"*)
                echo "# (no crontab)"
                ;;
            *)
                echo "ERROR reading crontab for $account: $output" >&2
                return 1
                ;;
        esac
    fi
}

collect_file() {
    local file="$1"

    echo "===== FILE: $file ====="
    normalize_cron < "$file"
    echo
    echo "SHA256: $(sha256sum "$file" | awk '{print $1}')"
    stat -c "Perms: %a  Owner: %U  Group: %G  Mtime: %y" "$file"
    if [[ -x "$file" ]]; then
        echo "Executable: YES"
    else
        echo "Executable: NO"
    fi
    echo
}

collect_directory() {
    local directory="$1"
    local file

    echo "===== DIR: $directory ====="

    while IFS= read -r -d '' file; do
        collect_file "$file"
    done < <(
        find "$directory" -maxdepth 1 -type f ! -name '.*' -print0 |
        sort -z
    )
}

collect_data() {
    local outfile="$1"
    local path

    {
        echo "===== USER CRONTAB ($ORIGINAL_USER) ====="
        collect_crontab "$ORIGINAL_USER"
        echo

        echo "===== ROOT CRONTAB ====="
        collect_crontab root
        echo

        for path in \
            /etc/crontab \
            /etc/anacrontab \
            /etc/cron.d \
            /etc/cron.hourly \
            /etc/cron.daily \
            /etc/cron.weekly \
            /etc/cron.monthly
        do
            if [[ -f "$path" ]]; then
                collect_file "$path"
            elif [[ -d "$path" ]]; then
                collect_directory "$path"
            else
                echo "===== $path ====="
                echo "# Path does not exist"
                echo
            fi
        done

        echo "===== /var/spool/cron/crontabs ====="

        if [[ -d /var/spool/cron/crontabs ]]; then
            while IFS= read -r -d '' path; do
                collect_file "$path"
            done < <(
                find /var/spool/cron/crontabs -type f -print0 |
                sort -z
            )
        else
            echo "# Directory does not exist"
        fi

    } > "$outfile"
}

echo "Collecting cron configuration..."

collect_data "$TMP"
mv -- "$TMP" "$CURRENT"

echo
echo "Comparing against trusted baseline..."

if compare_baseline \
    "$MODULE_DIR" "$CURRENT" "$PREVIOUS" "$MODULE_NAME"; then
    RESULT=0
else
    RESULT=$?
fi

case "$RESULT" in
    0)
        echo "Cron baseline check completed successfully."
        exit 0
        ;;

    1)
        if [[ "$ACCEPT" == "true" ]]; then
            echo
            echo "Accepting reviewed cron changes..."
            rotate_baseline "$MODULE_DIR" "$CURRENT" "$PREVIOUS" true
            exit 0
        else
            echo
            echo "Changes detected. Trusted baseline was NOT updated."
            echo "Review the differences before using --accept."
            exit 1
        fi
        ;;

    *)
        echo "ERROR: Baseline comparison failed."
        echo "Trusted baseline was NOT updated."
        exit 2
        ;;
esac
