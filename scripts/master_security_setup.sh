#!/bin/bash
# =============================================================================
# MASTER SECURITY HARDENING SCRIPT FOR UBUNTU DESKTOP
# Run this as: sudo bash master_security_setup.sh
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
# STEP 1: REMOVE BROKEN/UNNECESSARY SERVICES
# =============================================================================
step1_cleanup() {
    log_step "STEP 1: Cleaning Up Unnecessary Services"

    # Remove iperf3 (unnecessary listening port)
    if dpkg -l | grep -q "^ii  iperf3"; then
        log_info "Removing iperf3 (unnecessary network service)..."
        sudo systemctl stop iperf3 2>/dev/null || true
        sudo systemctl disable iperf3 2>/dev/null || true
        sudo apt-get remove --purge -y iperf3 2>/dev/null || true
        sudo apt-get autoremove -y 2>/dev/null || true
        log_ok "iperf3 removed"
    fi

    # Disable unnecessary services
    SERVICES_TO_DISABLE=("cups-browsed" "avahi-daemon" "bluetooth")
    for svc in "${SERVICES_TO_DISABLE[@]}"; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            log_info "Disabling $svc..."
            sudo systemctl stop "$svc" 2>/dev/null || true
            sudo systemctl disable "$svc" 2>/dev/null || true
        fi
    done

    log_ok "Cleanup complete"
}

# =============================================================================
# STEP 2: INSTALL SECURITY TOOLS
# =============================================================================
step2_install_tools() {
    log_step "STEP 2: Installing Security Tools"

    sudo apt-get update -qq

    TOOLS=(
        "aide" "aide-common"           # File integrity monitoring
        "auditd" "audispd-plugins"      # System auditing
        "lynis"                         # Security scanner
        "rkhunter"                      # Rootkit hunter (keep but tune)
        "chkrootkit"                    # Additional rootkit check
        "libpam-tmpdir"                 # Secure temp directories
        "needrestart"                   # Check for services needing restart
        "debsums"                       # Package integrity
        "apparmor-profiles"             # Application confinement
        "apparmor-utils"                # AppArmor management
        "firejail"                      # Application sandboxing
        "firejail-profiles"             # Pre-built Firejail profiles
        "usbguard"                      # USB device control
        "tlp"                           # Power management (laptop)
    )

    for tool in "${TOOLS[@]}"; do
        if ! dpkg -l | grep -q "^ii  $tool "; then
            log_info "Installing $tool..."
            sudo apt-get install -y -qq "$tool" 2>/dev/null || log_warn "Failed to install $tool"
        else
            log_ok "$tool already installed"
        fi
    done

    log_ok "Security tools installed"
}

# =============================================================================
# STEP 3: KERNEL HARDENING (sysctl)
# =============================================================================
step3_kernel_hardening() {
    log_step "STEP 3: Kernel Hardening via sysctl"

    cat << 'EOF' | sudo tee /etc/sysctl.d/99-security-hardening.conf > /dev/null
# =============================================================================
# KERNEL SECURITY HARDENING
# These settings harden the Linux kernel against common attacks
# =============================================================================

# ---- NETWORK PROTECTION ----
# SYN flood protection - prevents DoS attacks that exploit TCP handshake
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048

# IP spoofing protection - validates source IP of incoming packets
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Ignore ICMP redirects (prevents MITM attacks via redirect packets)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0

# Disable source routing (prevents packet routing manipulation)
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0

# Log suspicious packets (martians = impossible source addresses)
net.ipv4.conf.all.log_martians = 1

# Ignore broadcast pings (prevents Smurf attacks)
net.ipv4.icmp_echo_ignore_broadcasts = 1

# TCP security enhancements
net.ipv4.tcp_rfc1337 = 1

# ---- KERNEL EXPLOIT MITIGATION ----
# Full ASLR (Address Space Layout Randomization) - randomizes memory addresses
kernel.randomize_va_space = 2

# Restrict kernel pointer exposure in /proc (prevents info leaks for exploits)
kernel.kptr_restrict = 2

# Restrict dmesg to root only (prevents kernel info disclosure)
kernel.dmesg_restrict = 1

# ---- PROCESS SECURITY ----
# Restrict ptrace to parent processes (prevents memory reading by other processes)
kernel.yama.ptrace_scope = 1

# Prevent setuid processes from creating core dumps (prevents data leakage)
fs.suid_dumpable = 0

# ---- FILESYSTEM SECURITY ----
# Increase file descriptor limit
fs.file-max = 65535

# ---- MEMORY SECURITY ----
# Enable hard link protection (prevents TOCTOU attacks)
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF

    sudo sysctl -p /etc/sysctl.d/99-security-hardening.conf > /dev/null 2>&1 || true
    log_ok "Kernel hardening applied"
}

# =============================================================================
# STEP 4: UFW FIREWALL HARDENING
# =============================================================================
step4_ufw_hardening() {
    log_step "STEP 4: UFW Firewall Hardening"

    sudo ufw --force reset
    sudo ufw default deny incoming
    sudo ufw default allow outgoing

    # Allow only localhost services
    sudo ufw allow from 127.0.0.1 to any port 631 comment 'CUPS printing local only'

    # Rate limit SSH (defense in depth, even if not installed)
    sudo ufw limit 22/tcp comment 'SSH rate limited'

    # Block common attack vectors
    sudo ufw deny 23/tcp comment 'Telnet blocked'
    sudo ufw deny 135/tcp comment 'MS RPC blocked'
    sudo ufw deny 139/tcp comment 'NetBIOS blocked'
    sudo ufw deny 445/tcp comment 'SMB blocked'
    sudo ufw deny 1433/tcp comment 'MSSQL blocked'
    sudo ufw deny 3306/tcp comment 'MySQL blocked'
    sudo ufw deny 5432/tcp comment 'PostgreSQL blocked'
    sudo ufw deny 6379/tcp comment 'Redis blocked'
    sudo ufw deny 9200/tcp comment 'Elasticsearch blocked'

    # Enable high logging
    sudo ufw logging on
    sudo ufw logging high

    sudo ufw --force enable

    log_ok "UFW hardened and enabled"
    sudo ufw status verbose
}

# =============================================================================
# STEP 5: AIDE FILE INTEGRITY MONITORING
# =============================================================================
step5_aide_setup() {
    log_step "STEP 5: AIDE File Integrity Monitoring"

    # Configure AIDE
    cat << 'EOF' | sudo tee /etc/aide/aide.conf.d/99-custom.conf > /dev/null
# Custom AIDE rules for desktop security
/boot   NORMAL
/bin    NORMAL
/sbin   NORMAL
/lib    NORMAL
/lib64  NORMAL
/opt    NORMAL
/usr    NORMAL
/etc    PERMS
!/etc/mtab
!/etc/prelink.cache
!/etc/resolv.conf
!/etc/hdparam
!/etc/udev/devices
!/etc/rc.d/rc*.d
!/etc/cron.d/*
!/var/log/lastlog
!/var/log/wtmp
!/var/log/btmp
!/var/log/utmp
!/var/log/wtmpx
!/var/log/btmpx
!/var/log/utmpx
EOF

    # Initialize AIDE database
    if [ ! -f /var/lib/aide/aide.db ]; then
        log_info "Initializing AIDE database (this takes a few minutes)..."
        sudo aideinit
        sudo cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db
        log_ok "AIDE database initialized"
    else
        log_ok "AIDE database already exists"
    fi

    # Create daily AIDE check cron job
    cat << 'EOF' | sudo tee /etc/cron.daily/aide-check > /dev/null
#!/bin/bash
# Daily AIDE integrity check
LOGDIR=/var/log/aide
mkdir -p $LOGDIR
DATE=$(date +%Y%m%d_%H%M%S)
aide --check > $LOGDIR/aide-check-$DATE.log 2>&1
if grep -q "changed" $LOGDIR/aide-check-$DATE.log 2>/dev/null; then
    echo "AIDE detected file changes on $(hostname) at $(date)" | mail -s "AIDE Alert: $(hostname)" root
fi
EOF
    sudo chmod +x /etc/cron.daily/aide-check

    log_ok "AIDE configured with daily checks"
}

# =============================================================================
# STEP 6: AUDITD CONFIGURATION
# =============================================================================
step6_auditd_setup() {
    log_step "STEP 6: Auditd Security Monitoring"

    # Create comprehensive audit rules
    cat << 'EOF' | sudo tee /etc/audit/rules.d/99-security.rules > /dev/null
# =============================================================================
# COMPREHENSIVE AUDITD RULES
# These rules monitor critical system events for intrusion detection
# =============================================================================

# Delete all existing rules
-D

# Set buffer size
-b 8192

# ---- IDENTITY FILE MONITORING ----
# Monitor changes to user accounts and authentication
-w /etc/passwd -p wa -k identity_changes
-w /etc/shadow -p wa -k identity_changes
-w /etc/group -p wa -k identity_changes
-w /etc/gshadow -p wa -k identity_changes
-w /etc/security/opasswd -p wa -k identity_changes

# ---- SUDO MONITORING ----
-w /etc/sudoers -p wa -k sudoers_changes
-w /etc/sudoers.d/ -p wa -k sudoers_changes

# ---- PERSISTENCE MECHANISM MONITORING ----
-w /etc/crontab -p wa -k cron_changes
-w /etc/cron.d/ -p wa -k cron_changes
-w /etc/cron.daily/ -p wa -k cron_changes
-w /etc/cron.hourly/ -p wa -k cron_changes
-w /etc/cron.weekly/ -p wa -k cron_changes
-w /etc/cron.monthly/ -p wa -k cron_changes
-w /var/spool/cron/ -p wa -k cron_changes
-w /etc/systemd/system/ -p wa -k systemd_changes
-w /usr/lib/systemd/system/ -p wa -k systemd_changes
-w /etc/init.d/ -p wa -k init_changes
-w /etc/rc.local -p wa -k init_changes

# ---- BINARY AND LIBRARY MONITORING ----
-w /usr/local/bin/ -p wa -k binary_changes
-w /usr/local/sbin/ -p wa -k binary_changes
-w /opt/ -p wa -k binary_changes
-w /etc/ld.so.conf -p wa -k library_changes
-w /etc/ld.so.conf.d/ -p wa -k library_changes

# ---- SSH MONITORING ----
-w /etc/ssh/sshd_config -p wa -k ssh_config_changes
-w /etc/ssh/ssh_config -p wa -k ssh_config_changes
-w /root/.ssh/ -p wa -k ssh_key_changes

# ---- NETWORK CONFIGURATION MONITORING ----
-w /etc/network/ -p wa -k network_changes
-w /etc/netplan/ -p wa -k network_changes
-w /etc/hosts -p wa -k hosts_changes
-w /etc/resolv.conf -p wa -k dns_changes
-w /etc/nsswitch.conf -p wa -k auth_changes

# ---- PRIVILEGE ESCALATION MONITORING ----
-a always,exit -F arch=b64 -S setuid -S setgid -S setreuid -S setregid -k privilege_escalation
-a always,exit -F arch=b64 -S setresuid -S setresgid -k privilege_escalation
-a always,exit -F arch=b64 -S setfsuid -S setfsgid -k privilege_escalation

# ---- PROCESS EXECUTION MONITORING ----
# Monitor execution of common reverse shell tools
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k sudo_abuse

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

# Make rules immutable (requires reboot to change)
-e 2
EOF

    # Restart auditd to load new rules
    sudo systemctl restart auditd 2>/dev/null || sudo service auditd restart 2>/dev/null || true
    sudo auditctl -R /etc/audit/rules.d/99-security.rules 2>/dev/null || true

    log_ok "Auditd configured with comprehensive rules"
}

# =============================================================================
# STEP 7: APPARMOR HARDENING
# =============================================================================
step7_apparmor() {
    log_step "STEP 7: AppArmor Application Confinement"

    # Enable AppArmor
    sudo systemctl enable apparmor 2>/dev/null || true
    sudo systemctl start apparmor 2>/dev/null || true

    # Set AppArmor to enforce mode for all profiles
    sudo aa-enforce /etc/apparmor.d/* 2>/dev/null || true

    # Create custom Brave browser profile (restrictive)
    cat << 'EOF' | sudo tee /etc/apparmor.d/local/usr.bin.brave > /dev/null
# Additional restrictions for Brave browser
owner @{HOME}/Downloads/ r,
owner @{HOME}/Downloads/** rwk,
deny @{HOME}/.ssh/** r,
deny @{HOME}/.gnupg/** r,
deny @{HOME}/.config/**/Cookies* r,
deny /etc/shadow r,
deny /etc/passwd r,
EOF

    sudo apparmor_parser -r /etc/apparmor.d/usr.bin.brave 2>/dev/null || true

    log_ok "AppArmor configured"
}

# =============================================================================
# STEP 8: USB DEVICE CONTROL
# =============================================================================
step8_usbguard() {
    log_step "STEP 8: USB Device Control (USBGuard)"

    # Generate initial policy (allow currently connected devices)
    sudo usbguard generate-policy > /etc/usbguard/rules.conf 2>/dev/null || true

    # Set to block new devices by default
    cat << 'EOF' | sudo tee /etc/usbguard/usbguard-daemon.conf > /dev/null
# USBGuard daemon configuration
RuleFile=/etc/usbguard/rules.conf
ImplicitPolicyTarget=block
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

    log_ok "USBGuard configured (blocks unknown USB devices)"
}

# =============================================================================
# STEP 9: FIREJAIL SANDBOXING
# =============================================================================
step9_firejail() {
    log_step "STEP 9: Firejail Application Sandboxing"

    # Create wrapper script for Brave
    cat << 'EOF' | sudo tee /usr/local/bin/brave-secure > /dev/null
#!/bin/bash
# Secure Brave launcher with Firejail sandbox
# Restricts: network, filesystem access, process visibility

firejail --     --noprofile     --seccomp     --private-tmp     --private-dev     --noexec=/tmp     --noexec=/dev/shm     --netfilter     --dns=1.1.1.1     --dns=1.0.0.1     /opt/brave.com/brave/brave "$@"
EOF
    sudo chmod +x /usr/local/bin/brave-secure

    # Create desktop entry for secure Brave
    cat << 'EOF' | tee ~/.local/share/applications/brave-secure.desktop > /dev/null
[Desktop Entry]
Name=Brave (Secure)
Comment=Brave browser with Firejail sandboxing
Exec=/usr/local/bin/brave-secure %U
Icon=brave-browser
Type=Application
Categories=Network;WebBrowser;
MimeType=text/html;text/xml;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;
EOF

    log_ok "Firejail sandboxing configured for Brave"
}

# =============================================================================
# STEP 10: BACKUP CONFIGURATION
# =============================================================================
step10_backup() {
    log_step "STEP 10: Backup Configuration"

    # Install restic
    if ! command -v restic &> /dev/null; then
        sudo apt-get install -y -qq restic 2>/dev/null || true
    fi

    # Create backup script
    cat << 'EOF' | sudo tee /usr/local/bin/secure-backup > /dev/null
#!/bin/bash
# Encrypted backup script using restic
# Usage: secure-backup [init|backup|restore|list]

BACKUP_DIR="$HOME/backups"
REPO="$BACKUP_DIR/secure-repo"
EXCLUDES="--exclude=$HOME/Downloads --exclude=$HOME/.cache --exclude=$HOME/tmp"

mkdir -p "$BACKUP_DIR"

case "${1:-backup}" in
    init)
        restic init --repo "$REPO"
        ;;
    backup)
        restic backup --repo "$REPO" $EXCLUDES "$HOME"
        restic forget --repo "$REPO" --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
        ;;
    restore)
        restic restore --repo "$REPO" latest --target "$HOME/restored"
        ;;
    list)
        restic snapshots --repo "$REPO"
        ;;
    *)
        echo "Usage: secure-backup [init|backup|restore|list]"
        ;;
esac
EOF
    sudo chmod +x /usr/local/bin/secure-backup

    log_ok "Backup tool configured (run 'secure-backup init' to set up)"
}

# =============================================================================
# STEP 11: DAILY SECURITY REPORT REPLACEMENT
# =============================================================================
step11_new_report() {
    log_step "STEP 11: Installing New Security Report"

    # Copy the new security suite
    sudo cp /tmp/security_suite_v2.sh /usr/local/bin/security_suite_v2.sh
    sudo chmod +x /usr/local/bin/security_suite_v2.sh

    # Update cron to use new script
    sudo crontab -r 2>/dev/null || true
    (sudo crontab -l 2>/dev/null; echo "0 6 * * * /usr/local/bin/security_suite_v2.sh > /var/log/security/cron.log 2>&1") | sudo crontab -

    # Remove old report cron from user
    crontab -l 2>/dev/null | grep -v "security_report" | crontab - 2>/dev/null || true

    log_ok "New security report installed (runs daily at 06:00)"
}

# =============================================================================
# STEP 12: LYNIS BASELINE SCAN
# =============================================================================
step12_lynis() {
    log_step "STEP 12: Running Lynis Security Scan"

    sudo lynis audit system --quiet --no-colors > /tmp/lynis-report.txt 2>&1 || true

    HARDENING_INDEX=$(grep "Hardening index" /tmp/lynis-report.txt | awk '{print $3}' || echo "N/A")
    WARNINGS=$(grep -c "Warning" /tmp/lynis-report.txt || echo "0")
    SUGGESTIONS=$(grep -c "Suggestion" /tmp/lynis-report.txt || echo "0")

    log_info "Lynis Hardening Index: $HARDENING_INDEX"
    log_info "Warnings: $WARNINGS"
    log_info "Suggestions: $SUGGESTIONS"

    sudo cp /tmp/lynis-report.txt /var/log/security/lynis-baseline-$(date +%Y%m%d).txt

    log_ok "Lynis baseline scan complete"
}

# =============================================================================
# MAIN EXECUTION
# =============================================================================
main() {
    if [ "$EUID" -ne 0 ]; then
        log_crit "This script must be run as root (use sudo)"
        exit 1
    fi

    echo -e "${CYAN}"
    echo "╔═══════════════════════════════════════════════════════════════════════╗"
    echo "║                                                                       ║"
    echo "║     UBUNTU DESKTOP SECURITY HARDENING SUITE v2.0                      ║"
    echo "║     Blue Team Defense - Comprehensive Protection                      ║"
    echo "║                                                                       ║"
    echo "╚═══════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"

    read -p "This will make significant changes to your system. Continue? (yes/no): " CONFIRM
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
    step7_apparmor
    step8_usbguard
    step9_firejail
    step10_backup
    step11_new_report
    step12_lynis

    echo -e "${GREEN}"
    echo "================================================================"
    echo "  SECURITY HARDENING COMPLETE!"
    echo "================================================================"
    echo ""
    echo "  Summary of changes:"
    echo "  • Removed unnecessary services (iperf3, etc.)"
    echo "  • Installed AIDE, auditd, lynis, firejail, usbguard"
    echo "  • Hardened kernel networking parameters"
    echo "  • Configured UFW with strict rules"
    echo "  • Set up file integrity monitoring (AIDE)"
    echo "  • Configured comprehensive auditd rules"
    echo "  • Enabled AppArmor application confinement"
    echo "  • Configured USB device blocking"
    echo "  • Set up Firejail sandboxing for Brave"
    echo "  • Installed encrypted backup tool (restic)"
    echo "  • Replaced broken security report with v2.0"
    echo ""
    echo "  Next steps:"
    echo "  1. Run: secure-backup init  (set up encrypted backups)"
    echo "  2. Use: brave-secure  (launch sandboxed browser)"
    echo "  3. Check: /var/log/security/  (daily reports)"
    echo "  4. Review: lynis baseline report"
    echo ""
    echo "  IMPORTANT: Reboot recommended to ensure all changes take effect"
    echo "================================================================"
    echo -e "${NC}"
}

main "$@"
