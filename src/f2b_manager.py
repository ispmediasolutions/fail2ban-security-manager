#!/usr/bin/env python3
"""Fail2Ban Security Manager - lightweight local administration CLI."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Sequence

ALLOWLIST = Path("/etc/fail2ban/jail.d/99-local-allowlist.local")
JAIL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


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


def validate_jail_name(name: str) -> str:
    if not JAIL_NAME.fullmatch(name):
        raise ManagerError("Invalid jail name. Use 1-64 letters, digits, '.', '_' or '-'.")
    return name


def client(*args: str) -> str:
    return run(["fail2ban-client", *args]).stdout.strip()


def status() -> None:
    service = run(["systemctl", "is-active", "fail2ban"], check=False)
    print(f"Fail2Ban service: {service.stdout.strip() or 'unknown'}")
    print(client("ping"))


def jails() -> None:
    print(client("status"))


def jail(name: str) -> None:
    print(client("status", validate_jail_name(name)))


def list_bans(name: str) -> None:
    print(client("get", validate_jail_name(name), "banip") or
          "No banned IPs reported for this jail.")


def unban(address: str, name: str) -> None:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as exc:
        raise ManagerError(f"Invalid IP address: {address}") from exc
    require_root()
    print(client("set", validate_jail_name(name), "unbanip", str(parsed)))


def read_allowlist() -> list[str]:
    """Read only the ignoreip value from this tool's managed config."""
    if not ALLOWLIST.exists():
        return []
    in_default = False
    values: list[str] = []
    for raw_line in ALLOWLIST.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_default = line[1:-1].strip().lower() == "default"
            continue
        if in_default and "=" in line:
            key, value = line.split("=", 1)
            if key.strip().lower() == "ignoreip":
                for item in value.split():
                    try:
                        values.append(str(ipaddress.ip_network(item, strict=False)))
                    except ValueError:
                        raise ManagerError(
                            f"Invalid entry in managed allowlist: {item}"
                        )
    return sorted(set(values))


def _allowlist_content(values: list[str]) -> str:
    entries = sorted(set(values))
    suffix = (" " + " ".join(entries)) if entries else ""
    return (
        "# Managed by Fail2Ban Security Manager.\n"
        "[DEFAULT]\n"
        "ignoreip = 127.0.0.1/8 ::1" + suffix + "\n"
    )


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
    except Exception:
        try:
            temp_path.unlink(missing_ok=True)
        finally:
            raise


def write_allowlist(values: list[str]) -> None:
    require_root()
    original_exists = ALLOWLIST.exists()
    backup: Path | None = None
    if original_exists:
        stamp = datetime.now().strftime("%Y%m%d%H%M%S")
        backup = ALLOWLIST.with_name(f"{ALLOWLIST.name}.bak.{stamp}")
        shutil.copy2(ALLOWLIST, backup)

    _atomic_write(ALLOWLIST, _allowlist_content(values))
    try:
        run(["fail2ban-client", "-t"])
        run(["fail2ban-client", "reload"])
    except ManagerError as exc:
        if backup is not None:
            shutil.copy2(backup, ALLOWLIST)
        else:
            ALLOWLIST.unlink(missing_ok=True)
        # Best-effort reload of the restored configuration.
        run(["fail2ban-client", "reload"], check=False)
        raise ManagerError(
            f"Allowlist update was rolled back because Fail2Ban rejected it: {exc}"
        ) from exc


def allowlist_add(value: str) -> None:
    try:
        normalized = str(ipaddress.ip_network(value, strict=False))
    except ValueError as exc:
        raise ManagerError(f"Invalid IP address or CIDR: {value}") from exc
    require_root()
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
