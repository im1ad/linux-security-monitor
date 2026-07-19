#!/bin/bash
# =============================================================================
# Hardened Blue Team Security Suite for Ubuntu Desktop
# Author: Custom build for  # Linux Security Monitor
# =============================================================================

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

LOG_DIR="/var/log/security"
REPORT_DIR="/var/log/security/reports"
DATE=$(date '+%Y%m%d_%H%M%S')
REPORT_FILE="$REPORT_DIR/security_report_$DATE.txt"

mkdir -p "$LOG_DIR" "$REPORT_DIR"

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_ok() { echo -e "${GREEN}[OK]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_crit() { echo -e "${RED}[CRIT]${NC} $1"; }

# =============================================================================
# SECTION 1: SYSTEM BASELINE & INTEGRITY (AIDE)
# =============================================================================
setup_aide() {
    log_info "Setting up AIDE (Advanced Intrusion Detection Environment)..."

    if ! dpkg -l | grep -q "^ii  aide"; then
        sudo apt-get update -qq
        sudo apt-get install -y -qq aide aide-common
    fi

    # Initialize AIDE database if not exists
    if [ ! -f /var/lib/aide/aide.db ]; then
        log_info "Initializing AIDE database (this may take a few minutes)..."
        sudo aideinit
        sudo cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db
        log_ok "AIDE database initialized"
    else
        log_info "Running AIDE check..."
        sudo aide --check > "$LOG_DIR/aide_check_$DATE.log" 2>&1 || true
        if grep -q "changed" "$LOG_DIR/aide_check_$DATE.log" 2>/dev/null; then
            CHANGES=$(grep "changed" "$LOG_DIR/aide_check_$DATE.log" | head -5)
            log_warn "AIDE detected file changes:"
            echo "$CHANGES"
        else
            log_ok "AIDE: No unauthorized file changes detected"
        fi
    fi
}

# =============================================================================
# SECTION 2: EXPANDED AUDITD RULES
# =============================================================================
setup_auditd() {
    log_info "Configuring auditd rules..."

    sudo apt-get install -y -qq auditd audispd-plugins 2>/dev/null || true

    # Critical file monitoring
    sudo auditctl -w /etc/passwd -p wa -k identity_changes 2>/dev/null || true
    sudo auditctl -w /etc/shadow -p wa -k identity_changes 2>/dev/null || true
    sudo auditctl -w /etc/group -p wa -k identity_changes 2>/dev/null || true
    sudo auditctl -w /etc/sudoers -p wa -k sudoers_changes 2>/dev/null || true
    sudo auditctl -w /etc/sudoers.d/ -p wa -k sudoers_changes 2>/dev/null || true

    # Persistence mechanism monitoring
    sudo auditctl -w /etc/crontab -p wa -k cron_changes 2>/dev/null || true
    sudo auditctl -w /etc/cron.d/ -p wa -k cron_changes 2>/dev/null || true
    sudo auditctl -w /var/spool/cron/ -p wa -k cron_changes 2>/dev/null || true
    sudo auditctl -w /etc/systemd/system/ -p wa -k systemd_changes 2>/dev/null || true
    sudo auditctl -w /usr/local/bin/ -p wa -k binary_changes 2>/dev/null || true
    sudo auditctl -w /opt/ -p wa -k binary_changes 2>/dev/null || true

    # User activity monitoring
    sudo auditctl -w /home/ -p x -k user_commands 2>/dev/null || true
    sudo auditctl -a always,exit -F arch=b64 -S setuid -S setgid -S setreuid -S setregid -k privilege_escalation 2>/dev/null || true

    log_ok "Auditd rules configured"
}

# =============================================================================
# SECTION 3: NETWORK HARDENING
# =============================================================================
harden_network() {
    log_info "Hardening network configuration..."

    # Disable IPv6 if not needed (reduces attack surface)
    # Uncomment if you don't use IPv6
    # echo "net.ipv6.conf.all.disable_ipv6 = 1" | sudo tee -a /etc/sysctl.conf
    # echo "net.ipv6.conf.default.disable_ipv6 = 1" | sudo tee -a /etc/sysctl.conf

    # SYN flood protection
    echo "net.ipv4.tcp_syncookies = 1" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null
    echo "net.ipv4.tcp_max_syn_backlog = 2048" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null

    # IP spoofing protection
    echo "net.ipv4.conf.all.rp_filter = 1" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null
    echo "net.ipv4.conf.default.rp_filter = 1" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null

    # Ignore ICMP redirects (MITM prevention)
    echo "net.ipv4.conf.all.accept_redirects = 0" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null
    echo "net.ipv4.conf.default.accept_redirects = 0" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null
    echo "net.ipv4.conf.all.secure_redirects = 0" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null

    # Disable source routing
    echo "net.ipv4.conf.all.accept_source_route = 0" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null
    echo "net.ipv4.conf.default.accept_source_route = 0" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null

    # Log martian packets (spoofed packets)
    echo "net.ipv4.conf.all.log_martians = 1" | sudo tee -a /etc/sysctl.d/99-security.conf > /dev/null

    sudo sysctl -p /etc/sysctl.d/99-security.conf > /dev/null 2>&1 || true

    log_ok "Network hardening applied"
}

# =============================================================================
# SECTION 4: UFW HARDENING
# =============================================================================
harden_ufw() {
    log_info "Hardening UFW firewall..."

    sudo ufw --force reset
    sudo ufw default deny incoming
    sudo ufw default allow outgoing

    # Allow only essential services
    sudo ufw allow from 127.0.0.1 to any port 631 comment 'CUPS local only'

    # Rate limit SSH (even if not installed, defense in depth)
    sudo ufw limit 22/tcp comment 'SSH rate limited'

    # Block common attack ports
    sudo ufw deny 23/tcp comment 'Telnet blocked'
    sudo ufw deny 135/tcp comment 'MS RPC blocked'
    sudo ufw deny 139/tcp comment 'NetBIOS blocked'
    sudo ufw deny 445/tcp comment 'SMB blocked'

    # Enable logging
    sudo ufw logging on
    sudo ufw logging high

    sudo ufw --force enable

    log_ok "UFW hardened and enabled"
}

# =============================================================================
# SECTION 5: PROCESS & NETWORK MONITORING
# =============================================================================
monitor_processes() {
    log_info "Analyzing processes and network..."

    # Check for processes running from suspicious locations
    SUSPICIOUS=$(sudo find /tmp /dev/shm /var/tmp -maxdepth 2 -type f -executable 2>/dev/null | head -10)
    if [ -n "$SUSPICIOUS" ]; then
        log_warn "Executable files found in temp directories:"
        echo "$SUSPICIOUS"
    else
        log_ok "No suspicious executables in temp directories"
    fi

    # Check for processes with deleted binaries (common in malware)
    DELETED=$(sudo find /proc/*/exe -lname '*deleted*' 2>/dev/null | wc -l)
    if [ "$DELETED" -gt 0 ]; then
        log_crit "Found $DELETED processes with deleted binaries!"
        sudo find /proc/*/exe -lname '*deleted*' -exec ls -la {} \; 2>/dev/null | head -5
    else
        log_ok "No deleted-binary processes found"
    fi

    # Check listening ports
    LISTENING=$(sudo ss -tulnp | grep LISTEN | grep -v "127.0.0.1" | grep -v "::1" | wc -l)
    if [ "$LISTENING" -gt 0 ]; then
        log_warn "Public listening ports detected:"
        sudo ss -tulnp | grep LISTEN | grep -v "127.0.0.1" | grep -v "::1"
    else
        log_ok "No public listening ports (only localhost)"
    fi

    # Check for reverse shells / unusual network connections
    UNUSUAL=$(sudo ss -tunp state established 2>/dev/null | grep -v "127.0.0.1" | grep -v "192.168" | grep -v "10." | grep -v "172.1[6-9]" | grep -v "172.2[0-9]" | grep -v "172.3[0-1]" | head -10)
    if [ -n "$UNUSUAL" ]; then
        log_warn "External established connections:"
        echo "$UNUSUAL"
    fi
}

# =============================================================================
# SECTION 6: USER & PRIVILEGE AUDIT
# =============================================================================
audit_users() {
    log_info "Auditing user accounts and privileges..."

    # Check for UID 0 users
    ROOT_USERS=$(awk -F: '$3 == 0 {print $1}' /etc/passwd)
    ROOT_COUNT=$(echo "$ROOT_USERS" | wc -w)
    if [ "$ROOT_COUNT" -gt 1 ]; then
        log_crit "Multiple UID 0 users found: $ROOT_USERS"
    else
        log_ok "Only one UID 0 user: $ROOT_USERS"
    fi

    # Check sudo privileges
    SUDO_USERS=$(getent group sudo | cut -d: -f4 | tr ',' '\n')
    log_info "Users with sudo access:"
    echo "$SUDO_USERS"

    # Check for passwordless sudo
    PASSWDLESS=$(sudo grep -E '^%.*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null || true)
    if [ -n "$PASSWDLESS" ]; then
        log_crit "Passwordless sudo entries found:"
        echo "$PASSWDLESS"
    else
        log_ok "No passwordless sudo entries"
    fi

    # Check for new user accounts
    RECENT_USERS=$(sudo lastlog -t 7 2>/dev/null | grep -v "Never" | tail -n +2 || true)
    if [ -n "$RECENT_USERS" ]; then
        log_info "Recent logins (last 7 days):"
        echo "$RECENT_USERS"
    fi
}

# =============================================================================
# SECTION 7: PERSISTENCE CHECKS
# =============================================================================
check_persistence() {
    log_info "Checking for persistence mechanisms..."

    # Check systemd services
    SUSPICIOUS_SERVICES=$(systemctl list-units --type=service --state=running 2>/dev/null | grep -E "(backdoor|reverse|shell|ncat|netcat)" || true)
    if [ -n "$SUSPICIOUS_SERVICES" ]; then
        log_crit "Suspicious systemd services found:"
        echo "$SUSPICIOUS_SERVICES"
    else
        log_ok "No suspicious systemd services"
    fi

    # Check for SUID binaries that shouldn't be
    UNCOMMON_SUID=$(sudo find / -perm -4000 -type f 2>/dev/null | grep -v -E "(sudo|su|passwd|mount|umount|ping|chsh|chfn|newgrp|gpasswd|pkexec|snap-confine)" | head -10)
    if [ -n "$UNCOMMON_SUID" ]; then
        log_warn "Uncommon SUID binaries:"
        echo "$UNCOMMON_SUID"
    else
        log_ok "SUID binaries look normal"
    fi

    # Check .bashrc and .profile for backdoors
    for file in ~/.bashrc ~/.profile ~/.bash_profile; do
        if [ -f "$file" ]; then
            SUSPICIOUS=$(grep -E "(nc |ncat |python.*-c |bash -i |/dev/tcp|curl.*| |wget.*| )" "$file" 2>/dev/null || true)
            if [ -n "$SUSPICIOUS" ]; then
                log_crit "Suspicious entries in $file:"
                echo "$SUSPICIOUS"
            fi
        fi
    done
    log_ok "Shell profiles clean"
}

# =============================================================================
# SECTION 8: MEMORY & KERNEL CHECKS
# =============================================================================
check_kernel() {
    log_info "Checking kernel integrity..."

    # Check kernel taint
    TAINT=$(cat /proc/sys/kernel/tainted 2>/dev/null || echo "0")
    if [ "$TAINT" -ne 0 ]; then
        log_warn "Kernel taint value: $TAINT (non-zero indicates issues)"
    else
        log_ok "Kernel is clean (taint=0)"
    fi

    # Check loaded modules
    MODULE_COUNT=$(lsmod | tail -n +2 | wc -l)
    log_info "Loaded kernel modules: $MODULE_COUNT"

    # Check for unsigned modules (if Secure Boot enabled)
    if mokutil --sb-state 2>/dev/null | grep -q "SecureBoot enabled"; then
        UNSIGNED=$(sudo dmesg | grep -i "unsigned" | tail -5 || true)
        if [ -n "$UNSIGNED" ]; then
            log_warn "Unsigned modules detected:"
            echo "$UNSIGNED"
        else
            log_ok "All loaded modules are signed"
        fi
    fi
}

# =============================================================================
# SECTION 9: GENERATE REPORT
# =============================================================================
generate_report() {
    log_info "Generating security report..."

    cat > "$REPORT_FILE" << EOF
================================================================================
  Hardened Security Report
  Date: $(date)
  Host: $(hostname)
  User: $(whoami)
================================================================================

--- SYSTEM STATUS ---
Kernel: $(uname -r)
Uptime: $(uptime -p)
Load: $(cat /proc/loadavg | awk '{print $1, $2, $3}')
Memory: $(free -h | grep Mem | awk '{print $3"/"$2}')
Disk: $(df -h / | tail -1 | awk '{print $3"/"$2 " ("$5")"}')

--- NETWORK STATUS ---
$(sudo ss -tulnp | grep LISTEN)

--- ESTABLISHED CONNECTIONS ---
$(sudo ss -tunp state established 2>/dev/null | head -20)

--- UFW STATUS ---
$(sudo ufw status verbose)

--- RECENT LOGINS ---
$(last -n 10 2>/dev/null || echo "last command not available")

--- AIDE STATUS ---
$(aide --version 2>/dev/null | head -1 || echo "AIDE not installed")

--- AUDITD RULES ---
$(sudo auditctl -l 2>/dev/null | wc -l) rules active

--- CRON JOBS ---
User crontab: $(crontab -l 2>/dev/null | grep -v "^#" | grep -v "^$" | wc -l) lines
Root crontab: $(sudo crontab -l 2>/dev/null | grep -v "^#" | grep -v "^$" | wc -l) lines

================================================================================
EOF

    log_ok "Report saved to: $REPORT_FILE"

    # Email report (optional)
EMAIL_TO="${EMAIL_TO:-root}"

if command -v mail &> /dev/null; then
    cat "$REPORT_FILE" | mail -s "Security Report $(date +%Y-%m-%d)" "$EMAIL_TO" 2>/dev/null || true
fi

}

# =============================================================================
# MAIN EXECUTION
# =============================================================================
main() {
    echo -e "${CYAN}"
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║     HARDENED BLUE TEAM SECURITY SUITE v2.0                  ║"
    echo "║     Proactive Defense - Continuous Monitoring               ║"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"

    setup_aide
    setup_auditd
    harden_network
    harden_ufw
    monitor_processes
    audit_users
    check_persistence
    check_kernel
    generate_report

    echo -e "${GREEN}"
    echo "================================================================"
    echo "  Security scan complete. Review report above for details."
    echo "  Report saved to: $REPORT_FILE"
    echo "================================================================"
    echo -e "${NC}"
}

main "$@"
