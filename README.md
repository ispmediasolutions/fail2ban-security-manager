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
- List active jails and inspect a jail.
- List banned IPs for a jail.
- Unban an IP from a selected jail.
- Add an IP or CIDR to a managed allowlist file.
- Install Fail2Ban and deploy a conservative SSH jail configuration.
- Back up an existing managed configuration before changing it.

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

1. Keep an existing SSH session open while changing SSH protection.
2. Review your actual SSH port and logging backend before enabling protection.
3. Add trusted administrator IPs to the allowlist before enabling a jail, when appropriate.
4. Avoid broad allowlisted networks unless you explicitly trust them.
5. Test access from a second session before closing the original session.

The initial installer enables an SSH jail with a conservative retry policy. It uses the systemd backend and must be checked against the server's SSH logging configuration before production rollout.

## Commands

```text
f2b-manager status
f2b-manager jails
f2b-manager jail <name>
f2b-manager bans list --jail <name>
f2b-manager unban <ip> --jail <name>
f2b-manager allowlist add <ip-or-cidr>
f2b-manager allowlist list
```

## Configuration

Managed files:

- `/etc/fail2ban/jail.d/50-f2b-manager.local`
- `/etc/fail2ban/jail.d/99-local-allowlist.local`

The installer does not overwrite `/etc/fail2ban/jail.local`. It backs up an existing managed configuration before replacing it.

## Development

```bash
python3 -m unittest discover -s tests -v
```

No third-party Python dependencies are required.

## License

MIT. See [LICENSE](LICENSE).
