# Linux Security Monitor

A modular Linux security monitoring and hardening toolkit focused on system integrity, configuration monitoring, security auditing, and defensive Linux security research.

The project combines Bash-based monitoring automation, integrity baselines, security reporting, AppArmor experiments, and kernel-level observability.

**Primary environment:** Ubuntu Desktop / Debian-based Linux
**Primary language:** Bash
**Project focus:** Linux system security, host monitoring, integrity verification, and defensive security engineering.

---

## Overview

Linux Security Monitor is a collection of tools and experiments designed to improve visibility into a Linux system's security state.

The project focuses on identifying unexpected system changes, monitoring sensitive configuration areas, maintaining trusted baselines, and collecting security information for review.

It is also a practical learning environment for exploring Linux internals, mandatory access control, system auditing, and kernel observability.

## Features

### 1. System Security Monitoring

- Automated security report generation.
- Rootkit checks using `rkhunter`.
- Firewall monitoring with UFW.
- Fail2ban service monitoring.
- Network connection inspection.
- Auditd integration and status reporting.
- AppArmor status monitoring.
- System security configuration checks.

### 2. File Integrity and Baseline Monitoring

- SUID/SGID executable inventory.
- Linux file capability inventory.
- Baseline initialization and verification.
- Snapshot comparison.
- Unified diff generation.
- Historical baseline preservation.
- Explicit baseline acceptance.
- Configurable history retention.

The baseline system uses a shared Bash library to centralize comparison, initialization, and rotation operations.

### 3. Cron Configuration Monitoring

The cron monitoring module collects information about:

- User crontabs.
- Root crontab.
- `/etc/crontab`.
- `/etc/anacrontab`.
- `/etc/cron.d/`.
- Periodic cron directories.

It compares collected snapshots against previously accepted baselines and preserves historical versions.

Changes require explicit review before being accepted.

### 4. Automated Reporting

The reporting scripts provide security information about:

- Rootkit detection results.
- Firewall activity.
- Fail2ban status.
- Network connections.
- System security configuration.
- AppArmor status.
- Other available security utilities.

Reports can be generated locally and delivered through configured email infrastructure where supported.

### 5. Defensive Security Labs

**AppArmor Lab**

A practical environment for exploring Linux mandatory access control (MAC), profile enforcement, and application confinement.

**Kernel Lab**

Contains introductory kernel module development and observability experiments, including:

- Linux kernel module development in C.
- Kernel module compilation using Make.
- Kernel module loading and unloading.
- bpftrace-based monitoring experiments.

These labs are educational and intended for controlled testing.

---

## Architecture

The project uses a modular structure with shared configuration and reusable baseline functions.

```text
linux-security-monitor/
│
├── apparmor-lab/
│   ├── profiles/
│   ├── scripts/
│   └── tests/
│
├── kernel-lab/
│   └── hello/
│       ├── hello.c
│       ├── Makefile
│       └── *.bt
│
├── config/
│   └── config.conf
│
├── lib/
│   └── baseline.sh
│
├── scripts/
│   ├── baseline/
│   │   └── cron.sh
│   ├── aide_weekly_report.sh
│   ├── master_security_setup.sh
│   ├── quick_start.sh
│   ├── safe_hardening.sh
│   ├── security_report.sh
│   └── security_suite_v2.sh
│
├── auto-scan-downloads.sh
├── check-baseline.sh
├── install.sh
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
└── README.md
```

## Baseline Architecture

The baseline engine uses a shared configuration file:

`config/config.conf`

```bash
HISTORY_DAYS=90
COLOR_OUTPUT=true
VERBOSE=false
BASE_DIR="/var/lib/security-monitor"
```

The shared library is:

`lib/baseline.sh`

It provides reusable functions for:

- Baseline directory initialization.
- Snapshot comparison.
- Unified diff generation.
- Historical snapshot preservation.
- Controlled baseline rotation.
- Automatic cleanup of expired history and diff files.

### Storage locations

System-wide baseline data is stored outside the Git repository:

```text
/var/lib/security-monitor/
└── baselines/
    └── cron/
        ├── current.txt
        ├── previous.txt
        ├── history/
        └── diffs/
```

The SUID/SGID and file-capability checker also maintains its system-wide baselines under `/var/lib/security-monitor/baselines/`.

Keeping runtime security data outside the source repository separates system-specific inventories from application code.

---

## Installation

### Requirements

- Ubuntu or a compatible Debian-based Linux distribution.
- Bash.
- Git.
- Root privileges for system-wide monitoring.
- Standard Linux utilities such as `find`, `sort`, `diff`, and `awk`.

Depending on the functionality being used, additional tools may be required:

| Tool | Purpose |
|---|---|
| AIDE | File integrity monitoring |
| rkhunter | Rootkit detection |
| UFW | Firewall monitoring |
| fail2ban | Intrusion prevention monitoring |
| auditd | System audit events |
| AppArmor | Mandatory access control |
| getcap | File capability inventory |
| bpftrace | Kernel observability experiments |
| msmtp | Email report delivery |

### Clone the repository

```bash
git clone https://github.com/im1ad/linux-security-monitor.git

cd linux-security-monitor
```

### Review the installation script
The current `install.sh` is an informational placeholder.
It does not yet install dependencies, configure services,
or enable monitoring automatically.
An installation script is included:

```bash
less install.sh
```

Review its operations and dependencies before executing it.

The project is under active development, so installation and configuration requirements may vary between modules.

---

## Usage

### 1. Initialize security baselines

The SUID/SGID and file-capability checker requires root privileges.

Initialize the baseline:

```bash
sudo ./check-baseline.sh --init
```

Run subsequent checks:

```bash
sudo ./check-baseline.sh
```

The checker compares the current system inventory against the stored baseline.

### 2. Monitor cron configurations

Run:

```bash
sudo bash scripts/baseline/cron.sh
```

Review detected differences before accepting any changes.

To explicitly accept reviewed changes:

```bash
sudo bash scripts/baseline/cron.sh --accept
```

### 3. Generate a security report

```bash
sudo bash scripts/security_report.sh
```

Email delivery requires the appropriate `msmtp` configuration.

### 4. Explore the security labs

AppArmor experiments:

```bash
cd apparmor-lab
```

Kernel experiments:

```bash
cd kernel-lab/hello
```

Review individual lab instructions and source files before executing experiments.

---

## Development and Validation

Shell scripts can be checked using:

```bash
bash -n check-baseline.sh

bash -n scripts/security_report.sh

bash -n scripts/baseline/cron.sh
```

Static analysis:

```bash
shellcheck -S warning check-baseline.sh

shellcheck -S warning scripts/security_report.sh
```

Run additional checks on the other shell scripts as they are developed.

---

## Security Considerations

This project is intended for defensive security monitoring and Linux system administration.

Important considerations:

- Review detected changes before accepting new baselines.
- Protect baseline directories against unauthorized modification.
- Run privileged scripts only after reviewing their source.
- Keep security reports and machine-specific inventories private.
- Avoid committing credentials, private keys, or sensitive system information.
- Test hardening changes in a controlled environment.
- Do not assume that monitoring tools guarantee complete system security.

A baseline is only trustworthy if its initial state is established on a system you trust and its storage remains protected.

## Project Status

This is an actively developed personal Linux security engineering project.

Current development areas include:

- Improving baseline integrity and reliability.
- Expanding system monitoring coverage.
- Improving security reporting.
- Developing reusable monitoring modules.
- Exploring AppArmor policy enforcement.
- Learning Linux kernel observability and instrumentation.

Features and installation procedures may evolve as development progresses.

## License

MIT License. See [LICENSE](LICENSE) for details.

## Author

**Imad Moujahid**

GitHub: [@im1ad](https://github.com/im1ad)

Repository: [linux-security-monitor](https://github.com/im1ad/linux-security-monitor)
