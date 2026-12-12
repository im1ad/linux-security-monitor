#!/bin/bash
set -uo pipefail

DOWNLOAD_DIR="$HOME/Downloads"
LOG_DIR="$HOME/.local/share/security-monitor"
QUARANTINE="$DOWNLOAD_DIR/Quarantine"
LOG_FILE="$LOG_DIR/download_monitor.log"
JSON_LOG="$LOG_DIR/downloads.json"

mkdir -p "$LOG_DIR" "$QUARANTINE"

command -v inotifywait >/dev/null || { echo "inotifywait not installed."; exit 1; }

echo "[$(date)] Ultimate Security Monitor Started." >> "$LOG_FILE"

inotifywait -m -e close_write -e moved_to --format "%w%f" "$DOWNLOAD_DIR" |
while read -r FILE
do
    [ -f "$FILE" ] || continue
    [[ "$FILE" == "$QUARANTINE"* ]] && continue
    [[ "$FILE" == *.crdownload || "$FILE" == *.part ]] && continue

    SIZE1=$(stat -c %s "$FILE" 2>/dev/null || echo 0)
    sleep 2
    SIZE2=$(stat -c %s "$FILE" 2>/dev/null || echo 0)
    if [ "$SIZE1" -ne "$SIZE2" ] || [ "$SIZE2" -eq 0 ]; then
        continue
    fi

    BASENAME=$(basename "$FILE")
    PERMS=$(stat -c %A "$FILE" 2>/dev/null || echo "Unknown")
    MIME=$(file --mime-type -b "$FILE" 2>/dev/null || echo "Unknown")
    TYPE=$(file -b "$FILE" 2>/dev/null || echo "Unknown")

    TMP_HASH="/tmp/hash_$$.tmp"
    (nice -n 19 ionice -c 3 sha256sum "$FILE" > "$TMP_HASH" 2>/dev/null) &
    HASH_PID=$!

    RISK_SCORE=0
    ALERTS=""

    if [[ "$TYPE" =~ ELF|script|executable|AppImage ]]; then
        ALERTS+="Executable;"; RISK_SCORE=$((RISK_SCORE + 20))
    fi

    if [[ "$BASENAME" =~ \.(pdf|jpg|png|jpeg|doc|docx|xls|xlsx|txt|zip|rar)\.(exe|sh|js|bat|cmd|AppImage|bin)$ ]]; then
        ALERTS+="DoubleExtension;"; RISK_SCORE=$((RISK_SCORE + 40))
    fi

    if [ -x "$FILE" ]; then
        ALERTS+="ExecutablePermission;"; RISK_SCORE=$((RISK_SCORE + 10))
    fi

    if [[ "$BASENAME" =~ ^\. ]]; then
        ALERTS+="HiddenFile;"; RISK_SCORE=$((RISK_SCORE + 10))
    fi

    EXT="${FILE##*.}"
    EXT_LOWER=$(echo "$EXT" | tr '[:upper:]' '[:lower:]')
    case "$EXT_LOWER" in
        pdf) [[ "$MIME" != "application/pdf" ]] && { ALERTS+="MimeMismatch;"; RISK_SCORE=$((RISK_SCORE + 50)); } ;;
        jpg|jpeg) [[ "$MIME" != "image/jpeg" ]] && { ALERTS+="MimeMismatch;"; RISK_SCORE=$((RISK_SCORE + 50)); } ;;
        png) [[ "$MIME" != "image/png" ]] && { ALERTS+="MimeMismatch;"; RISK_SCORE=$((RISK_SCORE + 50)); } ;;
    esac

    CLAM="Not Installed"
    if command -v clamscan >/dev/null; then
        CLAM_OUTPUT=$(clamscan --no-summary "$FILE" 2>/dev/null) || true
        if echo "$CLAM_OUTPUT" | grep -q "FOUND"; then
            CLAM="INFECTED"
            ALERTS+="Malware;"
            RISK_SCORE=$((RISK_SCORE + 100))
        else
            CLAM="Clean"
        fi
    fi

    wait $HASH_PID
    SHA256=$(awk '{print $1}' "$TMP_HASH" 2>/dev/null || echo "Hash Failed")
    rm -f "$TMP_HASH"

    ACTION="ALLOW"
    if [ "$RISK_SCORE" -ge 80 ]; then
        ACTION="QUARANTINE"
    elif [ "$RISK_SCORE" -ge 40 ]; then
        ACTION="WARN"
    fi

    if [ "$ACTION" == "QUARANTINE" ]; then
        mv "$FILE" "$QUARANTINE/"
        chmod 000 "$QUARANTINE/$BASENAME"
        notify-send "🚨 CRITICAL THREAT" "Risk Score: $RISK_SCORE\nQuarantined: $BASENAME" -i dialog-error -u critical
    elif [ "$ACTION" == "WARN" ]; then
        notify-send "⚠️ Suspicious File" "Risk Score: $RISK_SCORE\nCheck: $BASENAME" -i dialog-warning -u normal
    fi

    {
        echo "======================================"
        echo "Date       : $(date)"
        echo "File       : $FILE"
        echo "Permissions: $PERMS"
        echo "Size       : $SIZE2 bytes"
        echo "Mime       : $MIME"
        echo "Type       : $TYPE"
        echo "SHA256     : $SHA256"
        echo "ClamAV     : $CLAM"
        echo "Risk Score : $RISK_SCORE ($ACTION)"
        if [ -n "$ALERTS" ]; then echo "ALERTS     : $ALERTS"; else echo "ALERTS     : None"; fi
        echo
    } >> "$LOG_FILE"

    JSON_FILE=$(echo "$FILE" | sed 's/"/\\"/g')
    echo "{\"time\":\"$(date -Iseconds)\",\"file\":\"$JSON_FILE\",\"sha256\":\"$SHA256\",\"mime\":\"$MIME\",\"risk_score\":$RISK_SCORE,\"action\":\"$ACTION\",\"alerts\":\"$ALERTS\"}" >> "$JSON_LOG"
done
