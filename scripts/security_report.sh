#!/bin/bash

# --- Lockfile to prevent duplicate runs ---
LOCKFILE="/tmp/security_report.lock"
if [ -f "$LOCKFILE" ]; then
    echo "Script already running (PID $(cat $LOCKFILE)). Exiting."
    exit 1
fi
echo $$ > "$LOCKFILE"
trap 'rm -f $LOCKFILE' EXIT

# =============================================
# Daily Security Audit Script v2.0
# For: Ubuntu/Debian systems
# Usage: sudo /usr/local/bin/security_report.sh
# =============================================

# --- Configuration ---
REPORT_DIR="${REPORT_DIR:-/tmp}"
REPORT_FILE="$REPORT_DIR/security_report_$(date +%Y%m%d).txt"


EMAIL_TO="${EMAIL_TO:-root}"

# System-local overrides (kept out of Git)
if [ -r /etc/security-monitor.conf ]; then
    . /etc/security-monitor.conf
fi

DATE_STAMP=$(date)
HOST_NAME=$(hostname)

THRESHOLD_DISK="${THRESHOLD_DISK:-85}"

DOWNLOAD_DIR="${DOWNLOAD_DIR:-$HOME/Downloads}"

# --- Helper function: Check if command exists ---
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# --- Start Building the Report ---
{
    echo "========================================"
    echo "  Daily Security Report"
    echo "  Date: $DATE_STAMP"
    echo "  Host: $HOST_NAME"
    echo "========================================"
    echo ""

    # ----------------------------------------------------------------------
    # 1. rkhunter Check
    # ----------------------------------------------------------------------
    echo "--- 1. rkhunter Check ---"
    if command_exists rkhunter; then
        /usr/bin/rkhunter --check --sk --report-warnings-only 2>/dev/null | grep -v "Skipped" > /tmp/rkhunter_warnings.txt
        if [ -s /tmp/rkhunter_warnings.txt ]; then
            echo "⚠️  WARNINGS FOUND:"
            cat /tmp/rkhunter_warnings.txt
        else
            echo "✅ No rkhunter warnings."
        fi
    else
        echo "ℹ️  rkhunter not installed."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 2. UFW Firewall Blocks
    # ----------------------------------------------------------------------
    echo "--- 2. UFW Firewall Blocks (last 100 log lines) ---"
    if command_exists ufw && [ -f /var/log/ufw.log ]; then
        BLOCKS=$(grep "UFW BLOCK" /var/log/ufw.log 2>/dev/null | tail -100 | wc -l)
        echo "Blocked connection attempts: $BLOCKS"
        if [ "$BLOCKS" -gt 0 ]; then
            echo "Top offending IPs:"
            grep "UFW BLOCK" /var/log/ufw.log 2>/dev/null | tail -100 | grep -oE 'SRC=[0-9.]+' | cut -d= -f2 | sort | uniq -c | sort -nr | head -5
        fi
    else
        echo "ℹ️  UFW not active or log file missing."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 3. fail2ban Status
    # ----------------------------------------------------------------------
    echo "--- 3. fail2ban Status ---"
    if command_exists fail2ban-client; then
        /usr/bin/fail2ban-client status sshd 2>/dev/null | grep -E "(Total banned|Currently banned)"
    else
        echo "ℹ️  fail2ban not installed."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 4a. Network Connections (Established)
    # ----------------------------------------------------------------------
    echo "--- 4a. Network Connections (Established) ---"
    ESTAB=$(/usr/bin/ss -antp | grep ESTAB | grep -v "127.0.0.1" | grep -v "::1")
    if [ -n "$ESTAB" ]; then
        echo "Established connections to external IPs:"
        echo "$ESTAB" | awk '{print $5 " -> " $6}' | head -10
        COUNT=$(echo "$ESTAB" | wc -l)
        if [ "$COUNT" -gt 10 ]; then
            echo "... and $(($COUNT - 10)) more"
        fi
    else
        echo "✅ No external established connections."
    fi
    echo ""

      # ----------------------------------------------------------------------
# 4b. Listening Ports
# ----------------------------------------------------------------------
echo "--- 4b. Listening Ports ---"

echo ""
echo "Localhost only:"
ss -tulnp | grep "127.0.0.1"

echo ""
echo "Multicast:"
ss -tulnp | grep "224.0.0.251"

echo ""
echo "Publicly reachable:"
PUBLIC=$(ss -tulnp | grep -E '0.0.0.0:|:::')
if [ -n "$PUBLIC" ]; then
    echo "$PUBLIC"
else
    echo "✅ None"
fi

echo ""    



    # ----------------------------------------------------------------------
    # 5. User Accounts
    # ----------------------------------------------------------------------
    echo "--- 5. User Accounts ---"
    EXTRA_ROOT=$(/usr/bin/getent passwd | /usr/bin/awk -F: '($3 == 0 && $1 != "root") {print $1}')
    if [ -n "$EXTRA_ROOT" ]; then
        echo "⚠️  WARNING: Extra UID 0 users found: $EXTRA_ROOT"
    else
        echo "✅ No extra UID 0 users."
    fi
    echo "Normal users (with login shells):"
    /usr/bin/getent passwd | /usr/bin/awk -F: '($3 >= 1000 && $7 !~ /nologin|false/) {print $1 " (UID: "$3")"}' | sort
    echo ""

    # ----------------------------------------------------------------------
    # 6. Disk Usage
    # ----------------------------------------------------------------------
    echo "--- 6. Disk Usage ---"
    /usr/bin/df -h | grep -v "tmpfs" | grep -v "squashfs" | while read line; do
        USAGE=$(echo "$line" | awk '{print $5}' | sed 's/%//')
        MOUNT=$(echo "$line" | awk '{print $6}')
        if [ -n "$USAGE" ] && [ "$USAGE" -gt "$THRESHOLD_DISK" ] 2>/dev/null; then
            echo "⚠️  ALERT: $MOUNT is at ${USAGE}% (threshold: ${THRESHOLD_DISK}%)"
        elif [ -n "$USAGE" ] && [ "$USAGE" -gt 70 ] 2>/dev/null; then
            echo "  $MOUNT is at ${USAGE}%"
        fi
    done
    echo ""
    /usr/bin/df -h | grep -v "tmpfs" | grep -v "squashfs"
    echo ""

    # ----------------------------------------------------------------------
    # 7. System Health
    # ----------------------------------------------------------------------
    echo "--- 7. System Health ---"
    echo "Load average: $(cat /proc/loadavg | awk '{print $1" "$2" "$3}')"
    echo "Memory usage: $(/usr/bin/free -h | grep Mem | awk '{print $3" / "$2}')"
    echo ""

    # ----------------------------------------------------------------------
    # 8. Recent Failed sudo Attempts
    # ----------------------------------------------------------------------
    echo "--- 8. Recent Failed sudo Attempts (last 24h) ---"
    FAILED_SUDO=$(/usr/bin/journalctl --since "24 hours ago" -u sudo 2>/dev/null | grep -i "failed" | wc -l)
    if [ "$FAILED_SUDO" -gt 0 ]; then
        echo "⚠️  $FAILED_SUDO failed sudo attempts in the last 24h."
        /usr/bin/journalctl --since "24 hours ago" -u sudo 2>/dev/null | grep -i "failed" | tail -3
    else
        echo "✅ No failed sudo attempts."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 9. Critical File Changes (auditd)
    # ----------------------------------------------------------------------
    echo "--- 9. Critical File Changes (auditd) ---"
    AUTH_CHANGES=$(ausearch -k identity_changes -ts today 2>/dev/null)
    if [ -n "$AUTH_CHANGES" ]; then
        echo "⚠️  User account changes detected today:"
        echo "$AUTH_CHANGES" | head -5
    else
        echo "✅ No user account changes detected today."
    fi
    SUDO_CHANGES=$(ausearch -k sudoers_changes -ts today 2>/dev/null)
    if [ -n "$SUDO_CHANGES" ]; then
        echo "⚠️  Sudoers file changes detected today:"
        echo "$SUDO_CHANGES" | head -5
    else
        echo "✅ No sudoers changes detected today."
    fi
    LS_CHANGES=$(ausearch -k ls_changes -ts today 2>/dev/null)
    if [ -n "$LS_CHANGES" ]; then
        echo "⚠️  /bin/ls (system command) changes detected:"
        echo "$LS_CHANGES" | head -5
    else
        echo "✅ No system command modifications detected."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 10. System Binary Integrity (debsums)
    # ----------------------------------------------------------------------
    echo "--- 10. System Binary Integrity (debsums) ---"
    if command_exists debsums; then
        DEBSUMS_OUT=$(sudo debsums -s 2>/dev/null | grep -E "/(bin|sbin|lib|lib64)/" | head -10)
        if [ -n "$DEBSUMS_OUT" ]; then
            echo "🚨 ALERT: Modified core system binaries (possible rootkit):"
            echo "$DEBSUMS_OUT"
        else
            echo "✅ All core system binaries match original checksums."
        fi
    else
        echo "ℹ️  debsums not installed. Run: sudo apt install debsums"
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 11. Scheduled Cron Jobs
    # ----------------------------------------------------------------------
    echo "--- 11. Scheduled Cron Jobs ---"
    USER_CRON=$(crontab -l 2>/dev/null | grep -v "^#" | wc -l)
    ROOT_CRON=$(sudo crontab -l 2>/dev/null | grep -v "^#" | wc -l)
    echo "   |- User crontab: $USER_CRON active lines"
    echo "   |- Root crontab: $ROOT_CRON active lines"
    if [ "$USER_CRON" -gt 0 ] || [ "$ROOT_CRON" -gt 0 ]; then
        echo "⚠️  Active cron jobs found. Review manually."
    else
        echo "✅ No active user/root crontabs."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 12. Kernel Modules (Tainted Check)
    # ----------------------------------------------------------------------
    echo "--- 12. Kernel Integrity (taint + modules) ---"
    if [ -r /proc/sys/kernel/tainted ]; then
        TAINT=$(< /proc/sys/kernel/tainted)
        MODCOUNT=$(lsmod | tail -n +2 | wc -l)
        echo "Loaded modules: $MODCOUNT | kernel taint value: $TAINT"
        if [ "$TAINT" -ne 0 ]; then
            echo "⚠️ Kernel is TAINTED:"
            if (( TAINT & 1 ));    then echo "   - proprietary module loaded"; fi
            if (( TAINT & 2 ));    then echo "   - module force-loaded"; fi
            if (( TAINT & 4096 )); then echo "   - out-of-tree module loaded"; fi
            if (( TAINT & 8192 )); then echo "   - unsigned module loaded"; fi
        else
            echo "✅ Kernel not tainted."
        fi
    else
        echo "ℹ️ Cannot read /proc/sys/kernel/tainted."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 13. Recent User Logins (last 24h)
    # ----------------------------------------------------------------------
    echo "--- 13. Recent User Logins (last 24h) ---"
    RECENT_LOGS=$(sudo journalctl -S "today" -u systemd-logind 2>/dev/null | grep "New session" | head -5)
    if [ -n "$RECENT_LOGS" ]; then
        echo "⚠️  Recent login sessions detected:"
        echo "$RECENT_LOGS"
    else
        echo "✅ No recent login sessions in the last 24h."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 14. SSH Server Configuration
    # ----------------------------------------------------------------------
    echo "--- 14. SSH Server Configuration ---"
    if [ -f /etc/ssh/sshd_config ]; then
        if sudo grep -q "^PermitRootLogin yes" /etc/ssh/sshd_config 2>/dev/null; then
            echo "🚨 WARNING: Root login is PERMITTED via SSH."
        else
            echo "✅ Root login is disabled."
        fi
        if sudo grep -q "^PasswordAuthentication yes" /etc/ssh/sshd_config 2>/dev/null; then
            echo "⚠️  Password authentication is enabled."
        else
            echo "✅ Password authentication is disabled (key-based only)."
        fi
    else
        echo "ℹ️  SSH server not installed."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 15. SUID/SGID Binaries
    # ----------------------------------------------------------------------
    echo "--- 15. SUID/SGID Binaries ---"
    TOTAL_SUID=$(sudo find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | wc -l)
    if [ "$TOTAL_SUID" -gt 150 ]; then
        echo "⚠️  Unusually high: $TOTAL_SUID SUID/SGID files."
        sudo find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | head -10
    else
        echo "✅ Total SUID/SGID files: $TOTAL_SUID (normal range)."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 16. Process Analysis (Blue Team Pro)
    # ----------------------------------------------------------------------
    echo "--- 16. Process Analysis ---"
    
    echo "Top 10 CPU-consuming processes:"
    ps aux --sort=-%cpu | head -11 | tail -10
    
    echo ""
    echo "Top 10 Memory-consuming processes:"
    ps aux --sort=-%mem | head -11 | tail -10
    
    echo ""
    echo "Processes running from /tmp or /dev/shm (suspicious):"
    ps aux | grep -E '^/tmp/|^/dev/shm/' | grep -v grep | head -5
    
    echo ""
    echo "Number of hidden processes detected:"
    HIDDEN_COUNT=$(sudo unhide quick 2>/dev/null | awk '/HIDDEN PID/ { count++ } END { print count+0 }')
    if [ "$HIDDEN_COUNT" -gt 0 ]; then
        echo "⚠️  $HIDDEN_COUNT hidden PIDs detected (investigate)."
    else
        echo "✅ No hidden processes detected."
    fi
    echo ""  

    # ----------------------------------------------------------------------
    # 17. Network Summary (Blue Team Pro)
    # ----------------------------------------------------------------------
    echo "--- 17. Network Summary ---"
    
    ESTAB_COUNT=$(sudo ss -antp | grep ESTAB | grep -v "127.0.0.1" | wc -l)
    echo "Established outgoing connections (excluding localhost): $ESTAB_COUNT"
    
    echo ""
    echo "Top remote IPs (connections):"
    sudo ss -antp | grep ESTAB | grep -v "127.0.0.1" | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -nr | head -5
    
    echo ""
    echo "Listening ports (public):"
    sudo ss -tuln | grep -E "0.0.0.0|:::" | grep -v "127.0.0.1" | wc -l
    echo "If greater than 0, run: sudo ss -tuln | grep -E '0.0.0.0|:::' | grep -v '127.0.0.1'"
    echo ""
  
    # ----------------------------------------------------------------------
    
       # ----------------------------------------------------------------------
# 18. Log Analysis Summary
# ----------------------------------------------------------------------
echo "--- 18. Log Analysis Summary ---"

FAILED_COUNT=$(journalctl --since "today" -u ssh 2>/dev/null | grep -c "Failed password")
echo "Failed SSH login attempts: $FAILED_COUNT"

echo ""
echo "Authentication failures:"
journalctl --since "today" 2>/dev/null | \
grep -Ei "authentication failure|Failed password|invalid user|sudo:.*authentication failure" | \
tail -10

echo ""
echo "Kernel errors:"
journalctl -p err --since "today" | tail -10

echo ""
echo "System crashes:"
journalctl --since "today" | \
grep -Ei "segfault|general protection fault|BUG:|panic|Oops" | \
tail -10

echo ""



    # ----------------------------------------------------------------------
    # 19. Recommended Actions (Blue Team Pro)
    # ----------------------------------------------------------------------
    echo "--- 19. Recommended Actions ---"
    
    if [ -n "$HIDDEN_COUNT" ] && [ "$HIDDEN_COUNT" -gt 0 ] 2>/dev/null; then
        echo "⚠️  Investigate hidden processes (run: sudo unhide quick)"
    else
        echo "✅ No hidden processes to investigate."
    fi
    
    if [ -n "$ESTAB_COUNT" ] && [ "$ESTAB_COUNT" -gt 20 ] 2>/dev/null; then
        echo "⚠️  Large number of outbound connections ($ESTAB_COUNT). Review."
    else
        echo "✅ Outbound connections look normal."
    fi
    
    if [ -n "$FAILED_COUNT" ] && [ "$FAILED_COUNT" -gt 10 ] 2>/dev/null; then
        echo "⚠️  High number of failed SSH logins ($FAILED_COUNT). Review."
    else
        echo "✅ No unusual login failures."
    fi
    echo ""
    
    # ----------------------------------------------------------------------
    # 20. New Downloads (Last 24h) - File Safety Check
    # ----------------------------------------------------------------------
    echo "--- 20. New Downloads (Last 24h) ---"
        
    if [ -d "$DOWNLOAD_DIR" ]; then
        NEW_FILES=$(find "$DOWNLOAD_DIR" -type f -mtime -1 2>/dev/null)
        
        if [ -z "$NEW_FILES" ]; then
            echo "✅ No new downloads in the last 24h."
        else
            TOTAL=$(echo "$NEW_FILES" | wc -l)
            echo "📁 Total new files: $TOTAL"
            
            TOTAL_SIZE=$(find "$DOWNLOAD_DIR" -type f -mtime -1 -exec du -b {} + 2>/dev/null | awk '{sum+=$1} END {print sum}')
            if [ -n "$TOTAL_SIZE" ]; then
                if [ "$TOTAL_SIZE" -gt 1073741824 ]; then
                    SIZE_HR=$(echo "scale=2; $TOTAL_SIZE/1073741824" | bc)" GB"
                elif [ "$TOTAL_SIZE" -gt 1048576 ]; then
                    SIZE_HR=$(echo "scale=2; $TOTAL_SIZE/1048576" | bc)" MB"
                else
                    SIZE_HR=$(echo "scale=0; $TOTAL_SIZE/1024" | bc)" KB"
                fi
                echo "📦 Total size: $SIZE_HR"
            fi
            
            SUSPICIOUS=$(echo "$NEW_FILES" | grep -iE '\.(exe|msi|deb|rpm|sh|bin|AppImage|apk|py|js|vbs|docm|xlsm|jar|ps1|pif|scr|bat|cmd|com)$')
            if [ -n "$SUSPICIOUS" ]; then
                echo "🚨 POTENTIALLY EXECUTABLE FILES DETECTED:"
                echo "$SUSPICIOUS" | head -10
                if [ "$(echo "$SUSPICIOUS" | wc -l)" -gt 10 ]; then
                    echo "... and $(($(echo "$SUSPICIOUS" | wc -l) - 10)) more"
                fi
            else
                echo "✅ No executable scripts or binaries detected."
            fi
            
            ARCHIVES=$(echo "$NEW_FILES" | grep -iE '\.(zip|rar|7z|tar|gz|bz2|xz)$')
            if [ -n "$ARCHIVES" ]; then
                echo "📦 Archives downloaded:"
                echo "$ARCHIVES" | head -5
            fi
            
            echo "📄 Most recent downloads:"
            find "$DOWNLOAD_DIR" -type f -mtime -1 -printf "%T@ %p\n" 2>/dev/null | sort -rn | head -5 | cut -d' ' -f2-
        fi
    else
        echo "ℹ️  Downloads directory not found."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 21. Persistence Checks (Backdoors & User Changes)
    # ----------------------------------------------------------------------
    echo "--- 21. Persistence Checks (Backdoors & User Changes) ---"

    if [ -f "$HOME/.bashrc" ]; then
        BASHRC_ENTRIES=$(grep -E "curl|wget|nc|bash -i|python -c" "$HOME/.bashrc" 2>/dev/null | grep -v "^#")
        if [ -n "$BASHRC_ENTRIES" ]; then
            echo "⚠️  Suspicious entries in .bashrc:"
            echo "$BASHRC_ENTRIES" | head -5
        else
            echo "✅ No suspicious .bashrc entries."
        fi
    fi

    if [ -f "$HOME/.profile" ]; then
        PROFILE_ENTRIES=$(grep -E "curl|wget|nc|bash -i|python -c" "$HOME/.profile" 2>/dev/null | grep -v "^#")
        if [ -n "$PROFILE_ENTRIES" ]; then
            echo "⚠️  Suspicious entries in .profile:"
            echo "$PROFILE_ENTRIES" | head -5
        else
            echo "✅ No suspicious .profile entries."
        fi
    fi

    if [ -f "$HOME/.bash_logout" ]; then
        LOGOUT_ENTRIES=$(grep -E "curl|wget|nc|bash -i|python -c" "$HOME/.bash_logout" 2>/dev/null | grep -v "^#")
        if [ -n "$LOGOUT_ENTRIES" ]; then
            echo "⚠️  Suspicious entries in .bash_logout:"
            echo "$LOGOUT_ENTRIES"
        else
            echo "✅ No suspicious .bash_logout entries."
        fi
    fi

    if [ -f "$HOME/.ssh/authorized_keys" ]; then
        KEYS_COUNT=$(wc -l < "$HOME/.ssh/authorized_keys")
        echo "ℹ️  Found $KEYS_COUNT SSH authorized key(s)."
        if [ "$KEYS_COUNT" -gt 5 ]; then
            echo "⚠️  Unusually high number of SSH keys! Review manually."
        fi
    else
        echo "✅ No SSH authorized_keys file."
    fi

    echo "→ Checking cron jobs..."
    CRON_SUSPICIOUS=$( (crontab -l 2>/dev/null; sudo crontab -l 2>/dev/null) | grep -E "curl|wget|nc|bash -i|python -c|http" | grep -v "^#" )
    if [ -n "$CRON_SUSPICIOUS" ]; then
        echo "⚠️  Suspicious cron entries found:"
        echo "$CRON_SUSPICIOUS"
    else
        echo "✅ No obvious suspicious cron entries."
    fi

    echo "→ Checking systemd timers..."
    TIMERS=$(systemctl list-timers --all --no-pager 2>/dev/null | grep -E "curl|wget|nc|bash|python" | head -5)
    if [ -n "$TIMERS" ]; then
        echo "⚠️  Potentially suspicious timers found:"
        echo "$TIMERS"
    else
        echo "✅ No suspicious systemd timers."
    fi

    if [ -f "/etc/rc.local" ]; then
        RC_ENTRIES=$(grep -E "curl|wget|nc|bash|python|sh" /etc/rc.local 2>/dev/null | grep -v "^#")
        if [ -n "$RC_ENTRIES" ]; then
            echo "⚠️  Suspicious entries in /etc/rc.local:"
            echo "$RC_ENTRIES"
        else
            echo "✅ No suspicious /etc/rc.local entries."
        fi
    fi

    echo "→ Sudo privileges:"
    getent group sudo | cut -d: -f4
    echo ""

       # ----------------------------------------------------------------------
# 22. Brave External Connections
# ----------------------------------------------------------------------
echo "--- 22. Brave Browser Connections ---"

ss -tnp state established 2>/dev/null |
grep '"brave"' |
awk '{print $5}' |
sed 's/\]:/:/g' |
sed 's/\[//g' |
cut -d: -f1 |
grep -Ev '^127\.|^10\.|^192\.168\.|^172\.(1[6-9]|2[0-9]|3[0-1])' |
sort |
uniq -c |
sort -nr

echo ""   




    # ----------------------------------------------------------------------
    # 23. Browser Extensions Review (Brave)
    # ----------------------------------------------------------------------
    echo "--- 23. Brave Extensions ---"
    USER_HOME="${USER_HOME:-$HOME}"
    BRAVE_DIR="$USER_HOME/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"

    if [ -d "$BRAVE_DIR" ]; then
        EXT_LIST=$(find "$BRAVE_DIR" -path "*/Extensions/*" -mindepth 2 -maxdepth 2 -type d 2>/dev/null)
        if [ -n "$EXT_LIST" ]; then
            echo "⚠️  Brave extensions found:"
            echo "$EXT_LIST" | while read -r ext_dir; do
                EXT_ID=$(basename "$ext_dir")
                MANIFEST=$(find "$ext_dir" -name "manifest.json" 2>/dev/null | sort -V | tail -n 1)
                if [ -f "$MANIFEST" ]; then
                    EXT_NAME=$(grep -m1 '"name"' "$MANIFEST" | cut -d'"' -f4)
                    echo "   - $EXT_NAME (ID: $EXT_ID)"
                else
                    echo "   - Unknown Extension (ID: $EXT_ID)"
                fi
            done
        else
            echo "✅ No extensions found."
        fi
    else
        echo "ℹ️  Brave browser profile directory not found at $BRAVE_DIR."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # 24. IP to Domain Resolution (Outbound Connections)
    # ----------------------------------------------------------------------
    echo "--- 24. IP to Domain Resolution ---"
    echo "→ Top external IPs and their domains:"
    sudo ss -tupn 2>/dev/null | grep ESTAB | grep -v "127.0.0.1" | grep -v "192.168." | grep -v "10." | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -nr | head -5 | while read count ip; do
        DOMAIN=$(host "$ip" 2>/dev/null | head -1 | awk '{print $5}' | sed 's/\.$//')
        if [ -n "$DOMAIN" ] && [ "$DOMAIN" != "3(NXDOMAIN)" ] && [ "$DOMAIN" != "2(SERVFAIL)" ]; then
            echo "  $count x $ip → $DOMAIN"
        else
            echo "  $count x $ip → (no PTR record)"
        fi
    done
    echo ""

    # ----------------------------------------------------------------------
    # 25. File Integrity Monitoring (Critical System Files)
    # ----------------------------------------------------------------------
    echo "--- 25. File Integrity Monitoring ---"
    
    CRITICAL_FILES=(
        "/etc/passwd"
        "/etc/shadow"
        "/etc/sudoers"
        "/etc/group"
        "/etc/hosts"
        "/etc/resolv.conf"
    )
    
    for file in "${CRITICAL_FILES[@]}"; do
        if [ -f "$file" ]; then
            MOD_TIME=$(stat -c "%y" "$file" 2>/dev/null | cut -d'.' -f1)
            SIZE=$(stat -c "%s" "$file" 2>/dev/null)
            HASH=$(sha256sum "$file" 2>/dev/null | awk '{print $1}')
            
            echo "  $file:"
            echo "    Modified: $MOD_TIME"
            echo "    Size: $SIZE bytes"
            echo "    SHA256: ${HASH:0:16}..."
        else
            echo "  $file: NOT FOUND"
        fi
    done
    echo ""

    # ----------------------------------------------------------------------
    # 26. Package Changes (New/Removed/Upgraded)
    # ----------------------------------------------------------------------
    echo "--- 26. Package Changes ---"
    
    BASELINE_FILE="/var/lib/security-monitor/baselines/packages/package_baseline.txt"
    CURRENT_PACKAGES=$(dpkg -l 2>/dev/null | grep -E '^ii' | awk '{print $2 " " $3}')
    
    if [ ! -f "$BASELINE_FILE" ]; then
        echo "Creating baseline of installed packages..."
        echo "$CURRENT_PACKAGES" > "$BASELINE_FILE"
        echo "✅ Baseline created. Run again tomorrow to see changes."
    else
        BASELINE_PACKAGES=$(cat "$BASELINE_FILE")
        NEW_PACKAGES=$(LC_ALL=C comm -23 <(echo "$CURRENT_PACKAGES" | LC_ALL=C sort) <(echo "$BASELINE_PACKAGES" | LC_ALL=C sort))
        REMOVED_PACKAGES=$(LC_ALL=C comm -13 <(echo "$CURRENT_PACKAGES" | LC_ALL=C sort) <(echo "$BASELINE_PACKAGES" | LC_ALL=C sort))
        
        if [ -n "$NEW_PACKAGES" ]; then
            echo "⚠️  New packages installed since last check:"
            echo "$NEW_PACKAGES" | head -10
            if [ "$(echo "$NEW_PACKAGES" | wc -l)" -gt 10 ]; then
                echo "... and $(($(echo "$NEW_PACKAGES" | wc -l) - 10)) more"
            fi
        else
            echo "✅ No new packages installed."
        fi
        
        if [ -n "$REMOVED_PACKAGES" ]; then
            echo "⚠️  Packages removed since last check:"
            echo "$REMOVED_PACKAGES" | head -5
        else
            echo "✅ No packages removed."
        fi
    fi
    echo ""

     echo "--- 27. Bank-Level Security Checks ---"

# 1. AppArmor Enforcement Status
echo "→ AppArmor Status:"
if command -v aa-status &> /dev/null; then
    enforce=$(aa-status | grep "profiles are in enforce mode" | awk '{print $1}')
    complain=$(aa-status | grep "profiles are in complain mode" | awk '{print $1}')
    if [ "$enforce" -gt 0 ]; then
        echo "  ✅ AppArmor: $enforce profiles enforcing, $complain profiles complaining."
    else
        echo "  ⚠️ WARNING: No AppArmor profiles are in enforce mode!"
    fi
else
    echo "  ⚠️ AppArmor is not installed!"
fi

# 2. Secure Boot Status
echo "→ Secure Boot Status:"
if command -v mokutil &> /dev/null; then
    if mokutil --sb-state | grep -q "SecureBoot enabled"; then
        echo "  ✅ Secure Boot is ENABLED."
    else
        echo "  🚨 CRITICAL: Secure Boot is DISABLED!"
    fi
else
    echo "  ℹ️ mokutil not installed. Cannot verify Secure Boot."
fi

# 3. Kernel Hardening (ASLR)
echo "→ Kernel Hardening (ASLR):"
aslr=$(sysctl -n kernel.randomize_va_space)
if [ "$aslr" == "2" ]; then
    echo "  ✅ ASLR is fully enabled (Value: 2)."
else
    echo "  🚨 CRITICAL: ASLR is weak or disabled (Value: $aslr)!"
fi

# 4. DNS Encryption Status (DoT)
echo "→ DNS Encryption Status:"
    if resolvectl status | grep -q "+DNSOverTLS"; then
    echo "  ✅ DNS over TLS (DoT) is ACTIVE. DNS queries to the configured resolver are encrypted."
else
    echo "  ⚠️ DNS over TLS is INACTIVE. DNS queries may be unencrypted, depending on resolver configuration."
fi

echo ""


echo "--- 29. AppArmor Enforcement Monitor ---"

# ---------- A. Profile mode summary ----------
if command -v aa-status >/dev/null 2>&1; then
    ENFORCED=$(aa-status --enforced 2>/dev/null)
    COMPLAINING=$(aa-status --complaining 2>/dev/null)

    echo "→ Enforcing: ${ENFORCED:-Unknown} | Complaining: ${COMPLAINING:-Unknown}"

    if [ -n "$COMPLAINING" ] && [ "$COMPLAINING" != "0" ]; then
        echo "⚠️ Profiles in complain mode (logging, not enforcing):"

        aa-status 2>/dev/null | awk '
            /profiles are in complain mode/ {f=1; next}
            /profiles are in enforce mode|profiles are in kill mode|profiles are in unconfined mode|processes are/ {f=0}
            f && /^[[:space:]]+/ {print "     " $1}
        '
    fi
else
    echo "⚠️ AppArmor tools not installed."
fi

echo ""

# ---------- B. DENIED events (rolling 24 hours) ----------
echo "→ AppArmor DENIED events (rolling last 24h):"

if command -v journalctl >/dev/null 2>&1; then
    DENIED_LOG=$(journalctl --since "24 hours ago" \
        --grep='apparmor="DENIED"' \
        --no-pager -o cat 2>/dev/null)
    JOURNAL_STATUS=$?

    if [ "$JOURNAL_STATUS" -ne 0 ]; then
        echo "⚠️ Unable to read the system journal."
    elif [ -z "$DENIED_LOG" ]; then
        echo "✅ No AppArmor DENIED events found in the journal for the last 24h."
    else
        DENIED_COUNT=$(printf '%s\n' "$DENIED_LOG" | grep -c .)

        echo "⚠️ $DENIED_COUNT AppArmor denial event(s) found."

        echo "→ Top profiles generating denials:"
        printf '%s\n' "$DENIED_LOG" |
            grep -o 'profile="[^"]*"' |
            sort | uniq -c | sort -nr | head -5 | sed 's/^/     /'

        echo "→ Most recent denial (truncated):"
        printf '%s\n' "$DENIED_LOG" |
            tail -1 | cut -c1-180 | sed 's/^/     /'
    fi
else
    echo "⚠️ journalctl is unavailable; denial monitoring could not run."
fi

echo ""

# ---------- C. Verify custom lab profile ----------
echo "→ Custom lab profile status:"

if command -v aa-status >/dev/null 2>&1; then
    AA_STATUS_OUTPUT=$(aa-status 2>/dev/null)

    if printf '%s\n' "$AA_STATUS_OUTPUT" | grep -q "apparmor_lab/test_script.sh"; then
        if printf '%s\n' "$AA_STATUS_OUTPUT" | awk '
            /profiles are in enforce mode/ {f=1; next}
            /profiles are in complain mode|profiles are in kill mode|profiles are in unconfined mode|processes are/ {f=0}
            f
        ' | grep -q "apparmor_lab/test_script.sh"; then
            echo "✅ Lab profile is ENFORCED."
        else
            echo "⚠️ Lab profile is loaded, but enforcing status was not confirmed."
        fi
    else
        echo "ℹ️ Lab profile is not currently loaded."
    fi
else
    echo "⚠️ Cannot verify lab profile: aa-status unavailable."
fi

echo ""


    # ----------------------------------------------------------------------
    # 30. Kernel Module Drift (read-only baselines)
    # ----------------------------------------------------------------------
    echo "--- 30. Kernel Module Drift (read-only) ---"
    BSD="${BASELINE_SCRIPT_DIR:-}"
    if [ -n "$BSD" ] && [ -x "$BSD/modules.sh" ] && [ -x "$BSD/module-files.sh" ]; then
        for m in modules module-files; do
            bash "$BSD/$m.sh" >/dev/null 2>&1; rc=$?
            case "$rc" in
                0) echo "✅ $m: clean" ;;
                1) echo "⚠️ $m: DRIFT detected (review, then --accept manually)" ;;
                *) echo "🚨 $m: error (exit $rc)" ;;
            esac
        done
    else
        echo "ℹ️ BASELINE_SCRIPT_DIR not set; module drift checks skipped."
    fi
    echo ""

    # ----------------------------------------------------------------------
    # FOOTER
    # ----------------------------------------------------------------------
    echo "========================================"
    echo "Report saved to: $REPORT_FILE"
    echo "========================================"

} > "$REPORT_FILE"

# ----------------------------------------------------------------------
# Send the email via msmtp
# ----------------------------------------------------------------------
/usr/bin/msmtp "$EMAIL_TO" < "$REPORT_FILE"

# ----------------------------------------------------------------------
# Print the report to terminal (for manual runs)
# ----------------------------------------------------------------------
cat "$REPORT_FILE"

# ----------------------------------------------------------------------
# Clean up temp files
# ----------------------------------------------------------------------
rm -f /tmp/rkhunter_warnings.txt
