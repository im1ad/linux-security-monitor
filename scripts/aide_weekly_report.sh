#!/bin/bash

# ==========================================================
# Weekly AIDE Security Report
# Version: 2.0
# ==========================================================
 EMAIL_TO="${EMAIL_TO:-root}"


REPORT_DIR="/var/log/security-reports"
mkdir -p "$REPORT_DIR"

REPORT="$REPORT_DIR/aide_weekly_$(date +%F).txt"
TMP="/tmp/aide_raw_$$.txt"

HOST=$(hostname)
DATE=$(date)

echo "Running AIDE..."

aide --config=/etc/aide/aide.conf --check > "$TMP" 2>&1

{

echo "========================================"
echo " Weekly AIDE Integrity Report"
echo "========================================"
echo
echo "Date : $DATE"
echo "Host : $HOST"
echo

############################################################
# Overall status
############################################################

if grep -q "Looks okay" "$TMP"; then
    STATUS="OK"
elif grep -q "found differences" "$TMP"; then
    STATUS="CHANGES DETECTED"
else
    STATUS="UNKNOWN"
fi

echo "Overall Status"
echo "--------------"
echo "$STATUS"
echo

############################################################
# Summary
############################################################

echo "Summary"
echo "-------"

grep -A5 "^Summary:" "$TMP"

echo

############################################################
# Security score
############################################################

critical=0

grep -q "/etc/passwd" "$TMP" && ((critical++))
grep -q "/etc/shadow" "$TMP" && ((critical++))
grep -q "/etc/sudoers" "$TMP" && ((critical++))
grep -q "/boot/" "$TMP" && ((critical++))
grep -q "/usr/bin/" "$TMP" && ((critical++))
grep -q "/usr/sbin/" "$TMP" && ((critical++))

echo "Security Score"
echo "--------------"

if [ "$critical" -eq 0 ]; then
    echo "★★★★★"
    echo
    echo "No critical system files changed."
else
    echo "★★☆☆☆"
    echo
    echo "Critical changes detected: $critical"
fi

echo

############################################################
# Critical files
############################################################

echo "Critical File Changes"
echo "---------------------"

grep -E \
"/etc/passwd|/etc/shadow|/etc/group|/etc/gshadow|/etc/sudoers|/boot|/usr/bin|/usr/sbin|/bin/|/sbin/|authorized_keys|systemd" \
"$TMP"

if [ $? -ne 0 ]; then
    echo "None"
fi

echo

############################################################
# Persistence
############################################################

echo "Persistence Checks"
echo "------------------"

grep -Ei \
"cron|systemd|authorized_keys|\.bashrc|\.profile|sudoers|passwd|shadow" \
"$TMP"

if [ $? -ne 0 ]; then
    echo "No persistence related changes."
fi

echo

############################################################
# Executables
############################################################

echo "Executable Changes"
echo "------------------"

grep -E \
"Added.*x|Removed.*x|Changed.*x|/usr/local/bin|/usr/bin|/bin/" \
"$TMP"

if [ $? -ne 0 ]; then
    echo "No executable changes."
fi

echo

############################################################
# Top modified directories
############################################################

echo "Most Modified Directories"
echo "-------------------------"

grep "^/" "$TMP" \
| awk -F/ '{print "/"$2"/"$3}' \
| sort \
| uniq -c \
| sort -rn \
| head -10

echo

############################################################
# Ignored runtime warnings
############################################################

echo "Ignored Runtime Warnings"
echo "------------------------"

grep "^WARNING:" "$TMP" \
| grep -E \
"gvfs|journal|snap|Session_|Cookies|Cache|GPUCache|Code Cache|Illegal seek"

echo

############################################################
# Recommendation
############################################################

echo "Recommendation"
echo "--------------"

if [ "$critical" -eq 0 ]; then
    echo "System appears healthy."
    echo "No critical integrity violations detected."
else
    echo "Review the critical changes immediately."
fi

echo
echo "========================================"
echo " End of report"
echo "========================================"

} > "$REPORT"

############################################################
# Email
############################################################

{
echo "Subject: Weekly AIDE Report - $HOST - $STATUS"
echo
cat "$REPORT"
} | /usr/bin/msmtp "$EMAIL_TO"

rm -f "$TMP"
