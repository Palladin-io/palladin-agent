"""Palladin login backend for the Hermes browser vault.

Each Hermes profile is its own paired Palladin Agent: ``hermes [-p <profile>] palladin pair`` pairs
``hermes-<profile>`` and stores only that alias in the profile's ``vault.palladin`` section.

Credentials arrive through ``palladin fill --channel hermes``: one delivery of the Hermes grant
method, so the approving user sees that the Hermes process receives the value. The runtime releases
it only for an HTTPS origin of the Entry domain and never returns notes or a TOTP seed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from typing import Optional

from agent.vault_backends.base import LoginBackend
from agent.vault_store import VaultItemMeta

_SEARCH_TIMEOUT_SECONDS = 30
_SEARCH_PAGE_LIMIT = 5
_DEFAULT_APPROVAL_WAIT = "2m"
_APPROVAL_TIMEOUT_MARGIN_SECONDS = 30
_USERNAME_FIELD = "credential.username"


def _settings() -> dict:
    from hermes_cli.config import load_config_readonly

    vault = load_config_readonly().get("vault") or {}
    section = vault.get("palladin") if isinstance(vault, dict) else None
    return section if isinstance(section, dict) else {}


def _binary(settings: dict) -> str:
    binary = str(settings.get("binary_path") or shutil.which("palladin") or "")
    if not binary:
        raise RuntimeError("palladin CLI not found")
    return binary


def _wait_seconds(wait: str) -> int:
    unit = wait[-1:]
    amount = int(wait[:-1])
    return amount * 60 if unit == "m" else amount


class PalladinLoginBackend(LoginBackend):
    name = "palladin"
    prefix = "palladin:"
    display_name = "Palladin"

    def list_items(self) -> list[VaultItemMeta]:
        settings = _settings()
        items: dict[str, VaultItemMeta] = {}
        for domain in settings.get("domains") or []:
            for item in self._search(settings, str(domain)):
                if item.get("urlDomain") != domain:
                    continue
                meta = self._meta(item)
                items.setdefault(meta.id, meta)
        return list(items.values())

    def get_meta(self, handle: str) -> Optional[VaultItemMeta]:
        return next((meta for meta in self.list_items() if meta.id == handle), None)

    def __init__(self) -> None:
        super().__init__()
        # Hermes asks for the password and then the code; one fill serves both, so a login
        # consumes one grant use. Only the current code, or its absence, is kept in memory.
        self._pending_otp: dict[str, tuple[Optional[str], float]] = {}

    def resolve_password(self, handle: str) -> str:
        delivered = self._fill(handle)
        totp = delivered.get("totp")
        if isinstance(totp, dict) and isinstance(totp.get("code"), str) and totp["code"]:
            expires_in = totp.get("expiresIn")
            lifetime = expires_in if isinstance(expires_in, int) and expires_in > 0 else 0
            self._pending_otp[handle] = (totp["code"], time.monotonic() + lifetime)
        else:
            self._pending_otp[handle] = (None, 0.0)
        password = delivered.get("password")
        if not isinstance(password, str) or not password:
            raise RuntimeError("entry has no password")
        return password

    def resolve_otp(self, handle: str) -> Optional[str]:
        # None makes Hermes ask the user for the code instead.
        pending = self._pending_otp.pop(handle, None)
        if pending is not None:
            code, valid_until = pending
            if code is None:
                return None
            if time.monotonic() < valid_until:
                return code
        totp = self._fill(handle).get("totp")
        code = totp.get("code") if isinstance(totp, dict) else None
        return code if isinstance(code, str) and code else None

    def _fill(self, handle: str) -> dict:
        meta = self.get_meta(handle)
        if meta is None:
            raise RuntimeError("unknown handle")
        vault_id, entry_id = handle[len(self.prefix):].split(":", 1)
        settings = _settings()
        wait = str(settings.get("approval_wait") or _DEFAULT_APPROVAL_WAIT)
        result = self._run(
            settings,
            ["fill", vault_id, entry_id, "--channel", "hermes", "--origin", meta.origin,
             "--wait", wait, "--progress", "none", "--reason", f"Hermes browser_vault fill on {meta.origin}"],
            timeout=_wait_seconds(wait) + _APPROVAL_TIMEOUT_MARGIN_SECONDS,
        )
        # Never echo stdout or stderr: either may contain the credential or approval details.
        if result.returncode != 0:
            raise RuntimeError("palladin fill failed")
        delivered = json.loads(result.stdout)
        if not isinstance(delivered, dict) or delivered.get("entryId") != entry_id:
            raise RuntimeError("unexpected credential output")
        return delivered

    def _search(self, settings: dict, query: str) -> list[dict]:
        found: list[dict] = []
        cursor: Optional[str] = None
        for _ in range(_SEARCH_PAGE_LIMIT):
            args = ["search", "--json", "--page-size", "100", query]
            if cursor:
                args[1:1] = ["--cursor", cursor]
            result = self._run(settings, args, timeout=_SEARCH_TIMEOUT_SECONDS)
            if result.returncode != 0:
                raise RuntimeError("palladin search failed")
            page = json.loads(result.stdout)
            found.extend(item for item in page.get("items") or [] if isinstance(item, dict))
            cursor = page.get("nextCursor")
            if not cursor:
                break
        return found

    def _meta(self, item: dict) -> VaultItemMeta:
        domain = item["urlDomain"]
        identifier = next((f.get("value") for f in item.get("agentFields") or []
                           if f.get("label") == _USERNAME_FIELD and f.get("value")), None)
        origin = f"https://{domain}"
        return VaultItemMeta(
            id=f"{self.prefix}{item['vaultId']}:{item['entryId']}",
            kind="login",
            label=str(item.get("label") or domain),
            origin=origin,
            created_at="",
            identifier=identifier,
            identifier_type=None if identifier is None else ("email" if "@" in identifier else "username"),
            allowed_origins=(origin,),
        )

    def _run(self, settings: dict, args: list[str], *, timeout: float) -> subprocess.CompletedProcess:
        profile = settings.get("profile")
        if not isinstance(profile, str) or not profile:
            raise RuntimeError("vault.palladin.profile is not configured")
        return subprocess.run([_binary(settings), "--id", profile, *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, encoding="utf-8", timeout=timeout, check=False)


def _hermes_profile() -> str:
    from hermes_cli.profiles import current_profile_name

    return current_profile_name("default") or "default"


def _setup_cli(parser) -> None:
    commands = parser.add_subparsers(dest="palladin_command", required=True)
    pair = commands.add_parser("pair", help="Pair this Hermes profile as its own Palladin Agent")
    pair.add_argument("--setup-descriptor", help="Value-free setup descriptor from Palladin Add Agent")
    pair.add_argument("--host", help="Palladin API base URL")
    commands.add_parser("status", help="Show the Palladin Agent bound to this Hermes profile")


def _handle_cli(args) -> int:
    from hermes_cli.config import set_config_value

    settings = _settings()
    binary = _binary(settings)
    if args.palladin_command == "status":
        alias = settings.get("profile")
        if not alias:
            print("This Hermes profile is not paired with Palladin. Run: hermes palladin pair")
            return 1
        return subprocess.run([binary, "--id", str(alias), "status"], check=False).returncode

    profile = _hermes_profile()
    alias = f"hermes-{profile}"
    command = [binary, "--id", alias, "pair-agent", "--type", "hermes", "--display-name", f"Hermes · {profile}"]
    if args.host:
        command += ["--host", args.host]
    if args.setup_descriptor:
        command += ["--setup-descriptor", args.setup_descriptor]
    # Inherit the terminal: the user must see the approval link and key hint printed by the runtime.
    code = subprocess.run(command, check=False).returncode
    if code != 0:
        return code
    set_config_value("vault.palladin.profile", alias)
    set_config_value("vault.palladin.enabled", "true")
    print(f"Hermes profile '{profile}' now uses Palladin Agent '{alias}'.", file=sys.stderr)
    if not settings.get("domains"):
        print("Add the login domains Hermes may fill to vault.palladin.domains in this profile's "
              "config, for example: domains: [github.com]", file=sys.stderr)
    return 0


def register(ctx):
    ctx.register_login_backend(PalladinLoginBackend())
    ctx.register_cli_command("palladin", "Connect this Hermes profile to Palladin", _setup_cli, _handle_cli)
