# Fail2Ban Security Manager

**A lightweight CLI to inspect and manage Fail2Ban on Linux servers.**

- **Author:** LuGaPoZa
- **Project:** ISP Media Solutions
- **Supported targets:** Ubuntu Server 22.04 / 24.04 (initial release)
- **Runtime:** Python 3.10+ standard library; Fail2Ban is installed by the installer.
- **Status:** Initial development / MVP

> This tool manages the local Fail2Ban service. It does not replace a firewall, SSH hardening, monitoring, backups, or an incident-response process.

## Features (MVP)

- Check Fail2Ban service and client availability.
- Show a read-only security overview, with optional SSH settings, managed allowlist, and nftables rule inspection.
- List active jails and inspect a jail.
- List banned IPs for a jail.
- Unban an IP from a selected jail.
- Add an IP or CIDR to a managed allowlist file, validating the configuration before reload and rolling back on failure.
- Install Fail2Ban without automatically enabling or rewriting an SSH jail.

## Quick start

```bash
git clone https://github.com/ispmediasolutions/fail2ban-security-manager.git
cd fail2ban-security-manager
sudo ./install.sh
```

Then:

```bash
sudo f2b-manager status
sudo f2b-manager jails
sudo f2b-manager bans list --jail sshd
sudo f2b-manager unban 203.0.113.10 --jail sshd
```

For a direct, non-installed run:

```bash
sudo python3 src/f2b_manager.py status
```

## SSH safety notes

The installer intentionally does not enable or modify the SSH jail. SSH ports, log backends, administrator IPs, and existing jail configuration vary between servers. Review these settings before enabling or changing SSH protection.

1. Keep an existing SSH session open while changing SSH protection.
2. Confirm your actual SSH port and logging backend.
3. Add trusted administrator IPs to the allowlist before enabling a jail, when appropriate.
4. Avoid broad allowlisted networks unless you explicitly trust them.
5. Test access from a second session before closing the original session.

## Commands

```text
f2b-manager status
f2b-manager security
f2b-manager security --detail
f2b-manager jails
f2b-manager jail <name>
f2b-manager bans list --jail <name>
f2b-manager unban <ip> --jail <name>
f2b-manager allowlist add <ip-or-cidr>
f2b-manager allowlist list
```

## Configuration

The tool manages:

- `/etc/fail2ban/jail.d/99-local-allowlist.local`

The installer does not overwrite existing Fail2Ban jail configuration. Allowlist changes are written atomically, the configuration is tested with `fail2ban-client -t`, and a failed validation or reload triggers a rollback attempt.

## Development

```bash
python3 -m unittest discover -s tests -v
```

No third-party Python dependencies are required.

## License

MIT. See [LICENSE](LICENSE).
