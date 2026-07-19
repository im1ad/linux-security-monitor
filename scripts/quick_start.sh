#!/bin/bash
# =============================================================================
# QUICK START - Run this first!
# =============================================================================

echo ""
echo "╔═══════════════════════════════════════════════════════════════════════╗"
echo "║                                                                       ║"
echo "║     UBUNTU DESKTOP SECURITY HARDENING - QUICK START                   ║"
echo "║                                                                       ║"
echo "╚═══════════════════════════════════════════════════════════════════════╝"
echo ""
echo "This will completely harden your system. Estimated time: 15-30 minutes"
echo ""
read -p "Continue? (yes/no): " CONFIRM

if [ "$CONFIRM" != "yes" ]; then
    echo "Aborted."
    exit 0
fi

# Copy scripts to temp for the master script to find them
cp security_suite_v2.sh /tmp/security_suite_v2.sh

# Run the master setup
sudo bash master_security_setup.sh

echo ""
echo "═══════════════════════════════════════════════════════════════════════"
echo "  SETUP COMPLETE!"
echo "═══════════════════════════════════════════════════════════════════════"
echo ""
echo "  Next steps:"
echo "  1. REBOOT your system: sudo reboot"
echo "  2. After reboot, initialize backups: secure-backup init"
echo "  3. Read the full guide: SECURITY_HARDENING_GUIDE.md"
echo "  4. Use 'Brave (Secure)' for browsing"
echo ""
echo "  Your daily security report will run at 06:00 every day"
echo ""
