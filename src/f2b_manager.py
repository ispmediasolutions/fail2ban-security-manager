#!/usr/bin/env python3
"""Fail2Ban Security Manager - lightweight local administration CLI."""

from __future__ import annotations

import argparse
import ipaddress
import os
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ALLOWLIST = Path("/etc/fail2ban/jail.d/99-local-allowlist.local")


class ManagerError(RuntimeError):
    """Expected operational error."""


def run(args: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            list(args), text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False
        )
    except FileNotFoundError as exc:
        raise ManagerError(f"Command not found: {args[0]}") from exc
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ManagerError(detail or f"Command failed: {' '.join(args)}")
    return result


def require_root() -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise ManagerError("Run this operation with sudo/root privileges.")


def client(*args: str) -> str:
    return run(["fail2ban-client", *args]).stdout.strip()


def status() -> None:
    service = run(["systemctl", "is-active", "fail2ban"], check=False)
    print(f"Fail2Ban service: {service.stdout.strip() or 'unknown'}")
    print(client("ping"))


def jails() -> None:
    print(client("status"))


def jail(name: str) -> None:
    print(client("status", name))


def list_bans(name: str) -> None:
    output = client("get", name, "banip")
    print(output or "No banned IPs reported for this jail.")


def unban(address: str, name: str) -> None:
    try:
        ipaddress.ip_address(address)
    except ValueError as exc:
        raise ManagerError(f"Invalid IP address: {address}") from exc
    require_root()
    print(client("set", name, "unbanip", address))


def read_allowlist() -> list[str]:
    if not ALLOWLIST.exists():
        return []
    values: list[str] = []
    for line in ALLOWLIST.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            values.extend(x.strip() for x in line.split(",") if x.strip())
    return values


def write_allowlist(values: list[str]) -> None:
    require_root()
    ALLOWLIST.parent.mkdir(parents=True, exist_ok=True)
    content = (
        "# Managed by Fail2Ban Security Manager\n"
        "[DEFAULT]\n"
        "ignoreip = 127.0.0.1/8 ::1 " + " ".join(sorted(set(values))) + "\n"
    )
    ALLOWLIST.write_text(content, encoding="utf-8")
    run(["fail2ban-client", "reload"], check=False)


def allowlist_add(value: str) -> None:
    try:
        normalized = str(ipaddress.ip_network(value, strict=False))
    except ValueError as exc:
        raise ManagerError(f"Invalid IP address or CIDR: {value}") from exc
    current = read_allowlist()
    if normalized in current:
        print(f"Already allowlisted: {normalized}")
        return
    write_allowlist(current + [normalized])
    print(f"Added to allowlist: {normalized}")


def allowlist_list() -> None:
    values = read_allowlist()
    if not values:
        print("No custom allowlist entries.")
        return
    print("\n".join(values))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="f2b-manager",
        description="Lightweight Fail2Ban administration CLI"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Show service and Fail2Ban health")
    sub.add_parser("jails", help="List active jails")

    p_jail = sub.add_parser("jail", help="Show details for one jail")
    p_jail.add_argument("name")

    p_bans = sub.add_parser("bans", help="Manage banned IP addresses")
    bans_sub = p_bans.add_subparsers(dest="bans_command", required=True)
    p_list = bans_sub.add_parser("list", help="List banned IPs")
    p_list.add_argument("--jail", required=True)

    p_unban = sub.add_parser("unban", help="Unban an IP from a jail")
    p_unban.add_argument("ip")
    p_unban.add_argument("--jail", required=True)

    p_allow = sub.add_parser("allowlist", help="Manage trusted IPs/CIDRs")
    allow_sub = p_allow.add_subparsers(dest="allow_command", required=True)
    p_add = allow_sub.add_parser("add", help="Add trusted IP or CIDR")
    p_add.add_argument("value")
    allow_sub.add_parser("list", help="List custom trusted IPs/CIDRs")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "status":
            status()
        elif args.command == "jails":
            jails()
        elif args.command == "jail":
            jail(args.name)
        elif args.command == "bans":
            list_bans(args.jail)
        elif args.command == "unban":
            unban(args.ip, args.jail)
        elif args.command == "allowlist":
            if args.allow_command == "add":
                allowlist_add(args.value)
            else:
                allowlist_list()
        return 0
    except ManagerError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
