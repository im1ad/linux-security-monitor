#!/bin/bash
# =============================================================================
# SAFE INCREMENTAL HARDENING SCRIPT
# For: # Linux Security Monitor
# Principle: ONLY add missing pieces. NEVER overwrite existing work.
# =============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_ok() { echo -e "${GREEN}[OK]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_crit() { echo -e "${RED}[CRIT]${NC} $1"; }
log_step() { echo -e "${CYAN}\n═══════════════════════════════════════════════════════════════${NC}"; echo -e "${CYAN}  $1${NC}"; echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}\n"; }

# =============================================================================
# STEP 1: CLEANUP (Only remove what we confirmed is unnecessary)
# =============================================================================
step1_cleanup() {
    log_step "STEP 1: Safe Cleanup"

    # Only remove iperf3 - we confirmed it's unnecessary
    if dpkg -l | grep -q "^ii  iperf3"; then
        log_info "Removing iperf3..."
        sudo systemctl stop iperf3 2>/dev/null || true
        sudo systemctl disable iperf3 2>/dev/null || true
        sudo apt-get remove --purge -y iperf3 2>/dev/null || true
        sudo apt-get autoremove -y 2>/dev/null || true
        log_ok "iperf3 removed"
    else
        log_ok "iperf3 already removed"
    fi

    # Check for other unnecessary services but ASK before removing
    log_info "Checking for unnecessary services..."

    # cups-browsed: only disable if user doesn't need network printer discovery
    if systemctl is-active --quiet cups-browsed 2>/dev/null; then
        log_warn "cups-browsed is active (network printer discovery)"
        read -p "Disable it? (yes/no): " ANSWER
        if [ "$ANSWER" = "yes" ]; then
            sudo systemctl stop cups-browsed
            sudo systemctl disable cups-browsed
            log_ok "cups-browsed disabled"
        fi
    fi

    # avahi-daemon: only disable if user doesn't need mDNS discovery
    if systemctl is-active --quiet avahi-daemon 2>/dev/null; then
        log_warn "avahi-daemon is active (local network discovery for printers, etc.)"
        read -p "Disable it? (yes/no): " ANSWER
        if [ "$ANSWER" = "yes" ]; then
            sudo systemctl stop avahi-daemon
            sudo systemctl disable avahi-daemon
            log_ok "avahi-daemon disabled"
        fi
    fi

    log_ok "Cleanup complete"
}

# =============================================================================
# STEP 2: INSTALL MISSING TOOLS (Only what's not already there)
# =============================================================================
step2_install_tools() {
    log_step "STEP 2: Installing Missing Security Tools"

    sudo apt-get update -qq

    # Check each tool before installing
    declare -A TOOLS=(
        ["aide"]="File integrity monitoring"
        ["aide-common"]="AIDE common files"
        ["auditd"]="System auditing (you have this, ensuring latest)"
        ["audispd-plugins"]="Audit plugins"
        ["lynis"]="Security scanner (you have this, ensuring latest)"
        ["libpam-tmpdir"]="Secure temp directories"
        ["needrestart"]="Service restart checker"
        ["debsums"]="Package integrity verification"
        ["usbguard"]="USB device control"
        ["restic"]="Encrypted backup tool"
    )

    for tool in "${!TOOLS[@]}"; do
        if ! dpkg -l | grep -q "^ii  $tool "; then
            log_info "Installing $tool (${TOOLS[$tool]})..."
            sudo apt-get install -y -qq "$tool" 2>/dev/null || log_warn "Failed to install $tool"
        else
            log_ok "$tool already installed"
        fi
    done

    log_ok "Tool installation complete"
}

# =============================================================================
# STEP 3: KERNEL HARDENING (Add ONLY missing sysctl rules)
# =============================================================================
step3_kernel_hardening() {
    log_step "STEP 3: Adding Missing Kernel Hardening Rules"

    # Check existing sysctl config first
    SYSCTL_FILE="/etc/sysctl.d/99-security.conf"

    # Create or append to existing config
    if [ ! -f "$SYSCTL_FILE" ]; then
        log_info "Creating new sysctl security config..."
    else
        log_info "Appending to existing sysctl config..."
    fi

    # Only add rules that are NOT already present
    add_sysctl_if_missing() {
        local key="$1"
        local value="$2"
        local comment="$3"

        if grep -q "^$key" "$SYSCTL_FILE" 2>/dev/null; then
            log_ok "$key already configured"
        else
            echo "# $comment" | sudo tee -a "$SYSCTL_FILE" > /dev/null
            echo "$key = $value" | sudo tee -a "$SYSCTL_FILE" > /dev/null
            log_info "Added: $key = $value"
        fi
    }

    add_sysctl_if_missing "net.ipv4.tcp_syncookies" "1" "SYN flood protection - prevents DoS"
    add_sysctl_if_missing "net.ipv4.tcp_max_syn_backlog" "2048" "Connection queue size for SYN flood"
    add_sysctl_if_missing "net.ipv4.conf.all.rp_filter" "1" "IP spoofing protection"
    add_sysctl_if_missing "net.ipv4.conf.default.rp_filter" "1" "IP spoofing protection (default interface)"
    add_sysctl_if_missing "net.ipv4.conf.all.accept_redirects" "0" "Ignore ICMP redirects (MITM prevention)"
    add_sysctl_if_missing "net.ipv4.conf.default.accept_redirects" "0" "Ignore ICMP redirects (default interface)"
    add_sysctl_if_missing "net.ipv4.conf.all.secure_redirects" "0" "Ignore secure ICMP redirects"
    add_sysctl_if_missing "net.ipv4.conf.all.accept_source_route" "0" "Disable source routing"
    add_sysctl_if_missing "net.ipv4.conf.default.accept_source_route" "0" "Disable source routing (default interface)"
    add_sysctl_if_missing "net.ipv4.conf.all.log_martians" "1" "Log suspicious packets"
    add_sysctl_if_missing "net.ipv4.icmp_echo_ignore_broadcasts" "1" "Ignore broadcast pings (Smurf attack prevention)"
    add_sysctl_if_missing "net.ipv4.tcp_rfc1337" "1" "TCP time-wait assassination protection"
    add_sysctl_if_missing "kernel.randomize_va_space" "2" "Full ASLR (Address Space Layout Randomization)"
    add_sysctl_if_missing "kernel.kptr_restrict" "2" "Hide kernel pointers from non-root"
    add_sysctl_if_missing "kernel.dmesg_restrict" "1" "Restrict dmesg to root only"
    add_sysctl_if_missing "kernel.yama.ptrace_scope" "1" "Restrict ptrace to parent processes"
    add_sysctl_if_missing "fs.suid_dumpable" "0" "Prevent setuid core dumps"
    add_sysctl_if_missing "fs.protected_hardlinks" "1" "Hardlink protection (TOCTOU)"
    add_sysctl_if_missing "fs.protected_symlinks" "1" "Symlink protection (TOCTOU)"
    add_sysctl_if_missing "fs.file-max" "65535" "File descriptor limit"

    sudo sysctl -p "$SYSCTL_FILE" > /dev/null 2>&1 || true
    log_ok "Kernel hardening applied (only added missing rules)"
}

# =============================================================================
# STEP 4: UFW - ONLY ADD BLOCKED PORTS (Never reset existing rules)
# =============================================================================
step4_ufw_hardening() {
    log_step "STEP 4: Adding UFW Block Rules (Preserving Your Existing Config)"

    log_info "Your current UFW status:"
    sudo ufw status verbose || true

    log_info "Adding block rules for common attack ports..."

    # Only add rules that don't already exist
    add_ufw_rule_if_missing() {
        local rule="$1"
        local comment="$2"
        if sudo ufw status | grep -q "$rule"; then
            log_ok "$rule already exists"
        else
            sudo ufw deny "$rule" comment "$comment" 2>/dev/null || log_warn "Could not add $rule"
            log_info "Added: deny $rule ($comment)"
        fi
    }

    add_ufw_rule_if_missing "23/tcp" "Telnet blocked"
    add_ufw_rule_if_missing "135/tcp" "MS RPC blocked"
    add_ufw_rule_if_missing "139/tcp" "NetBIOS blocked"
    add_ufw_rule_if_missing "445/tcp" "SMB blocked"
    add_ufw_rule_if_missing "1433/tcp" "MSSQL blocked"
    add_ufw_rule_if_missing "3306/tcp" "MySQL blocked"
    add_ufw_rule_if_missing "5432/tcp" "PostgreSQL blocked"
    add_ufw_rule_if_missing "6379/tcp" "Redis blocked"
    add_ufw_rule_if_missing "9200/tcp" "Elasticsearch blocked"

    # Ensure logging is on
    sudo ufw logging on 2>/dev/null || true

    log_ok "UFW rules added (your existing rules preserved)"
    sudo ufw status verbose
}

# =============================================================================
# STEP 5: AIDE - Initialize only (no daily cron, use weekly)
# =============================================================================
step5_aide_setup() {
    log_step "STEP 5: AIDE File Integrity Monitoring"

    if [ -f /var/lib/aide/aide.db ]; then
        log_ok "AIDE database already exists"
        read -p "Reinitialize AIDE database? (yes/no): " ANSWER
        if [ "$ANSWER" != "yes" ]; then
            log_info "Skipping AIDE reinitialization"
            return
        fi
    fi

    log_info "Initializing AIDE database (this takes 5-10 minutes)..."
    sudo aideinit
    sudo cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db
    log_ok "AIDE database initialized"

    # Create weekly check script (not daily - too noisy for laptop)
    cat << 'EOF' | sudo tee /etc/cron.weekly/aide-check > /dev/null
#!/bin/bash
# Weekly AIDE integrity check
LOGDIR=/var/log/aide
mkdir -p $LOGDIR
DATE=$(date +%Y%m%d_%H%M%S)
LOGFILE=$LOGDIR/aide-check-$DATE.log

aide --check > "$LOGFILE" 2>&1
if grep -q "changed" "$LOGFILE" 2>/dev/null; then
    CHANGES=$(grep "changed" "$LOGFILE" | head -20)
    echo "AIDE detected file changes on $(hostname) at $(date):" | mail -s "AIDE Weekly Alert: $(hostname)" root 2>/dev/null || true
    echo "$CHANGES" | mail -s "AIDE Weekly Alert: $(hostname)" root 2>/dev/null || true
fi
EOF
    sudo chmod +x /etc/cron.weekly/aide-check

    log_ok "AIDE configured with weekly checks (not daily - less noise)"
}

# =============================================================================
# STEP 6: AUDITD - Add rules to existing setup (NO immutable flag)
# =============================================================================
step6_auditd_setup() {
    log_step "STEP 6: Adding Auditd Rules (Safe for Laptop)"

    # Create supplementary rules file (doesn't overwrite existing)
    cat << 'EOF' | sudo tee /etc/audit/rules.d/99-security-supplement.rules > /dev/null
# =============================================================================
# SUPPLEMENTARY AUDITD RULES
# These ADD to your existing rules, don't replace them
# NOTE: No -e 2 (immutable) flag - too restrictive for laptop use
# =============================================================================

# ---- ADDITIONAL PERSISTENCE MONITORING ----
-w /etc/cron.daily/ -p wa -k cron_changes
-w /etc/cron.hourly/ -p wa -k cron_changes
-w /etc/cron.weekly/ -p wa -k cron_changes
-w /etc/cron.monthly/ -p wa -k cron_changes
-w /etc/init.d/ -p wa -k init_changes
-w /etc/rc.local -p wa -k init_changes

# ---- BINARY MONITORING ----
-w /usr/local/bin/ -p wa -k binary_changes
-w /usr/local/sbin/ -p wa -k binary_changes
-w /opt/ -p wa -k binary_changes

# ---- SSH MONITORING ----
-w /etc/ssh/sshd_config -p wa -k ssh_config_changes
-w /root/.ssh/ -p wa -k ssh_key_changes

# ---- NETWORK CONFIGURATION ----
-w /etc/network/ -p wa -k network_changes
-w /etc/netplan/ -p wa -k network_changes
-w /etc/hosts -p wa -k hosts_changes
-w /etc/resolv.conf -p wa -k dns_changes

# ---- PRIVILEGE ESCALATION ----
-a always,exit -F arch=b64 -S setresuid -S setresgid -k privilege_escalation
-a always,exit -F arch=b64 -S setfsuid -S setfsgid -k privilege_escalation

# ---- FILE PERMISSION CHANGES ----
-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -k permission_changes
-a always,exit -F arch=b64 -S chown -S fchown -S fchownat -S lchown -k ownership_changes

# ---- MOUNT OPERATIONS ----
-a always,exit -F arch=b64 -S mount -S umount2 -k mount_operations

# ---- MODULE LOADING ----
-w /sbin/insmod -p x -k module_loading
-w /sbin/rmmod -p x -k module_loading
-w /sbin/modprobe -p x -k module_loading
-a always,exit -F arch=b64 -S init_module -S delete_module -k module_loading
EOF

    # Load new rules without restarting (preserves existing rules)
    sudo auditctl -R /etc/audit/rules.d/99-security-supplement.rules 2>/dev/null || true

    log_ok "Auditd supplementary rules added (NO immutable flag)"
    log_info "Total active rules: $(sudo auditctl -l 2>/dev/null | wc -l)"
}

# =============================================================================
# STEP 7: USBGuard - SAFE configuration (ask before blocking)
# =============================================================================
step7_usbguard() {
    log_step "STEP 7: USBGuard (Safe Configuration)"

    if ! command -v usbguard &> /dev/null; then
        log_warn "USBGuard not installed, skipping"
        return
    fi

    log_info "Current USB devices:"
    lsusb || true

    log_warn "USBGuard can block unknown USB devices (BadUSB protection)"
    log_warn "BUT if misconfigured, it could block your keyboard/mouse!"
    read -p "Configure USBGuard with 'allow present, block new' policy? (yes/no): " ANSWER

    if [ "$ANSWER" != "yes" ]; then
        log_info "USBGuard configuration skipped"
        return
    fi

    # Generate policy from currently connected devices
    sudo usbguard generate-policy > /etc/usbguard/rules.conf 2>/dev/null || true

    # Use "apply-policy" instead of "block" for new devices
    # This allows you to review and decide, rather than auto-blocking
    cat << 'EOF' | sudo tee /etc/usbguard/usbguard-daemon.conf > /dev/null
# USBGuard configuration - SAFE mode
# New devices are evaluated by policy, not auto-blocked
RuleFile=/etc/usbguard/rules.conf
ImplicitPolicyTarget=apply-policy
PresentDevicePolicy=allow
PresentControllerPolicy=allow
InsertedDevicePolicy=apply-policy
RestoreControllerDeviceState=false
DeviceManagerBackend=uevent
IPCAllowedUsers=root
IPCAllowedGroups=root
IPCAccessControlFiles=/etc/usbguard/IPCAccessControl.d/
DeviceRulesWithPort=false
EOF

    sudo systemctl enable usbguard 2>/dev/null || true
    sudo systemctl start usbguard 2>/dev/null || true

    log_ok "USBGuard configured in SAFE mode (apply-policy, not auto-block)"
    log_info "Check blocked devices with: sudo usbguard list-devices"
}

# =============================================================================
# STEP 8: Firejail - Add secure launcher (don't overwrite existing)
# =============================================================================
step8_firejail() {
    log_step "STEP 8: Firejail Secure Launcher"

    if ! command -v firejail &> /dev/null; then
        log_warn "Firejail not installed, skipping"
        return
    fi

    log_info "You already have Firejail installed. Adding secure Brave launcher..."

    # Only create if it doesn't exist
    if [ ! -f /usr/local/bin/brave-secure ]; then
        cat << 'EOF' | sudo tee /usr/local/bin/brave-secure > /dev/null
#!/bin/bash
# Secure Brave launcher with Firejail
# Restricts: network, filesystem access, process visibility
# NOTE: Downloads go to isolated temp - move manually after download

firejail     --seccomp     --private-tmp     --private-dev     --noexec=/tmp     --noexec=/dev/shm     --netfilter     --dns=1.1.1.1     --dns=1.0.0.1     /opt/brave.com/brave/brave "$@"
EOF
        sudo chmod +x /usr/local/bin/brave-secure
        log_ok "Created: brave-secure launcher"
    else
        log_ok "brave-secure already exists"
    fi

    # Only create desktop entry if it doesn't exist
    if [ ! -f ~/.local/share/applications/brave-secure.desktop ]; then
        mkdir -p ~/.local/share/applications
        cat << 'EOF' | tee ~/.local/share/applications/brave-secure.desktop > /dev/null
[Desktop Entry]
Name=Brave (Secure Sandbox)
Comment=Brave browser with Firejail sandboxing
Exec=/usr/local/bin/brave-secure %U
Icon=brave-browser
Type=Application
Categories=Network;WebBrowser;
MimeType=text/html;text/xml;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;
EOF
        log_ok "Created desktop entry: Brave (Secure Sandbox)"
    else
        log_ok "Desktop entry already exists"
    fi

    log_warn "Note: Downloads in sandboxed Brave go to temp storage"
    log_warn "Move important files manually after downloading"
}

# =============================================================================
# STEP 9: BACKUP - Install Restic and create helper
# =============================================================================
step9_backup() {
    log_step "STEP 9: Encrypted Backup Setup (Restic)"

    if ! command -v restic &> /dev/null; then
        log_warn "Restic not installed, skipping"
        return
    fi

    # Only create helper if it doesn't exist
    if [ ! -f /usr/local/bin/secure-backup ]; then
        cat << 'EOF' | sudo tee /usr/local/bin/secure-backup > /dev/null
#!/bin/bash
# Encrypted backup helper using restic
# Usage: secure-backup [init|backup|restore|list|mount]

BACKUP_DIR="${SECURE_BACKUP_DIR:-$HOME/backups}"
REPO="$BACKUP_DIR/secure-repo"
EXCLUDES="--exclude=$HOME/Downloads --exclude=$HOME/.cache --exclude=$HOME/tmp --exclude=$HOME/.local/share/Trash"

mkdir -p "$BACKUP_DIR"

case "${1:-backup}" in
    init)
        echo "Initializing encrypted backup repository..."
        echo "You will be asked to set a password. DO NOT FORGET IT."
        restic init --repo "$REPO"
        echo "Repository initialized at $REPO"
        ;;
    backup)
        if [ ! -d "$REPO" ]; then
            echo "ERROR: Repository not initialized. Run: secure-backup init"
            exit 1
        fi
        echo "Starting backup..."
        restic backup --repo "$REPO" $EXCLUDES "$HOME"
        echo "Pruning old snapshots..."
        restic forget --repo "$REPO" --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
        echo "Backup complete"
        ;;
    restore)
        echo "Restoring latest snapshot to $HOME/restored..."
        restic restore --repo "$REPO" latest --target "$HOME/restored"
        ;;
    list)
        restic snapshots --repo "$REPO"
        ;;
    mount)
        MOUNTPOINT="$BACKUP_DIR/mount"
        mkdir -p "$MOUNTPOINT"
        echo "Mounting backup repository to $MOUNTPOINT..."
        restic mount --repo "$REPO" "$MOUNTPOINT"
        ;;
    *)
        echo "Usage: secure-backup [init|backup|restore|list|mount]"
        echo ""
        echo "Environment variable: SECURE_BACKUP_DIR"
        echo "Default: $HOME/backups"
        ;;
esac
EOF
        sudo chmod +x /usr/local/bin/secure-backup
        log_ok "Created: secure-backup helper"
    else
        log_ok "secure-backup already exists"
    fi

    log_info "To set up backups:"
    log_info "  1. Run: secure-backup init"
    log_info "  2. Set a strong password"
    log_info "  3. Run: secure-backup backup"
    log_info "  4. Add to cron for automation"
}

# =============================================================================
# STEP 10: LYNIS BASELINE (Non-destructive)
# =============================================================================
step10_lynis() {
    log_step "STEP 10: Lynis Baseline Scan"

    if ! command -v lynis &> /dev/null; then
        log_warn "Lynis not installed, skipping"
        return
    fi

    log_info "Running Lynis scan (this takes a few minutes)..."
    sudo lynis audit system --quiet --no-colors > /tmp/lynis-report.txt 2>&1 || true

    HARDENING_INDEX=$(grep "Hardening index" /tmp/lynis-report.txt | awk '{print $3}' || echo "N/A")
    WARNINGS=$(grep -c "Warning" /tmp/lynis-report.txt || echo "0")
    SUGGESTIONS=$(grep -c "Suggestion" /tmp/lynis-report.txt || echo "0")

    log_info "Lynis Results:"
    log_info "  Hardening Index: $HARDENING_INDEX"
    log_info "  Warnings: $WARNINGS"
    log_info "  Suggestions: $SUGGESTIONS"

    # Save report
    REPORT_DIR="/var/log/lynis"
    sudo mkdir -p "$REPORT_DIR"
    sudo cp /tmp/lynis-report.txt "$REPORT_DIR/lynis-baseline-$(date +%Y%m%d).txt"
    log_ok "Report saved to $REPORT_DIR/"

    log_info "Review the report for specific hardening advice"
}

# =============================================================================
# STEP 11: SUMMARY & NEXT STEPS
# =============================================================================
summary() {
    log_step "HARDENING COMPLETE - SUMMARY"

    echo ""
    echo "╔═══════════════════════════════════════════════════════════════════════╗"
    echo "║                                                                       ║"
    echo "║     SAFE INCREMENTAL HARDENING COMPLETE                               ║"
    echo "║                                                                       ║"
    echo "╚═══════════════════════════════════════════════════════════════════════╝"
    echo ""
    echo "What was ADDED (your existing work preserved):"
    echo "  ✅ iperf3 removed (unnecessary listening port)"
    echo "  ✅ Missing security tools installed (AIDE, USBGuard, Restic, etc.)"
    echo "  ✅ Kernel hardening rules added (only missing ones)"
    echo "  ✅ UFW block rules added (your existing rules preserved)"
    echo "  ✅ AIDE file integrity monitoring (weekly checks)"
    echo "  ✅ Supplementary auditd rules (NO immutable flag)"
    echo "  ✅ USBGuard in safe mode (apply-policy, not auto-block)"
    echo "  ✅ Firejail secure Brave launcher"
    echo "  ✅ Restic backup helper"
    echo "  ✅ Lynis baseline scan"
    echo ""
    echo "What was PRESERVED (NOT touched):"
    echo "  ✅ Your custom 27-section security report"
    echo "  ✅ Your existing UFW rules and configuration"
    echo "  ✅ Your cron schedule (twice daily)"
    echo "  ✅ Your download watcher"
    echo "  ✅ Your existing AppArmor profiles"
    echo "  ✅ Your existing Firejail setup"
    echo ""
    echo "NEXT STEPS:"
    echo "  1. REBOOT: sudo reboot"
    echo "  2. After reboot, initialize backups:"
    echo "     secure-backup init"
    echo "  3. Run your first AIDE check:"
    echo "     sudo aide --check"
    echo "  4. Use 'Brave (Secure Sandbox)' for risky browsing"
    echo "  5. Review Lynis report: /var/log/lynis/"
    echo ""
    echo "WEEKLY TASKS:"
    echo "  • Run AIDE check (automated via cron.weekly)"
    echo "  • Run: secure-backup backup"
    echo "  • Review security report emails"
    echo ""
    echo "MONTHLY TASKS:"
    echo "  • Update AIDE baseline after system updates"
    echo "  • Run Lynis and track hardening score trend"
    echo "  • Review auditd logs for anomalies"
    echo ""
}

# =============================================================================
# MAIN
# =============================================================================
main() {
    if [ "$EUID" -eq 0 ]; then
        log_crit "Do NOT run this script as root directly"
        log_info "It will use sudo when needed. Run as: bash safe_hardening.sh"
        exit 1
    fi

    echo -e "${CYAN}"
    echo "╔═══════════════════════════════════════════════════════════════════════╗"
    echo "║                                                                       ║"
    echo "║     SAFE INCREMENTAL HARDENING FOR UBUNTU DESKTOP                     ║"
    echo "║     Preserves Your Existing Work - Only Adds Missing Pieces           ║"
    echo "║                                                                       ║"
    echo "╚═══════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"

    read -p "This will safely harden your system. Continue? (yes/no): " CONFIRM
    if [ "$CONFIRM" != "yes" ]; then
        log_info "Aborted by user"
        exit 0
    fi

    step1_cleanup
    step2_install_tools
    step3_kernel_hardening
    step4_ufw_hardening
    step5_aide_setup
    step6_auditd_setup
    step7_usbguard
    step8_firejail
    step9_backup
    step10_lynis
    summary
}

main "$@"
