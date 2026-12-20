# Roadmap

## v0.1.0 - CLI MVP
- [x] Service health check
- [x] List active jails
- [x] Inspect a jail
- [x] List banned IPs
- [x] Unban validated IP address
- [x] Managed allowlist
- [x] Ubuntu installer with managed-config backup

## v0.2.0
- [ ] Configure jails through validated templates
- [ ] Show Fail2Ban version and backend details
- [ ] Add structured JSON output
- [ ] Add tests with mocked subprocess calls

## v0.3.0
- [ ] Nginx jail profiles
- [ ] nftables/iptables action diagnostics
- [ ] Export security audit report

## Production hardening
- [ ] Integration tests on Ubuntu 22.04 and 24.04
- [ ] Verify SSH log backend on supported server images
- [ ] Package release and checksum signing
