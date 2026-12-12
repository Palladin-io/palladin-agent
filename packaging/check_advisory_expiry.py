"""Enforce the owner's time limits for temporary advisory exceptions."""

import sys
import tomllib
from datetime import date, datetime, timezone
from pathlib import Path

EXPIRES_ON = date(2027, 1, 1)
TEMPORARY_IDS = {"RUSTSEC-2026-0370", "RUSTSEC-2026-0371", "RUSTSEC-2026-0372"}
MCP_EXPIRES_ON = date(2026, 11, 25)
MCP_TEMPORARY_IDS = {"RUSTSEC-2026-0457", "RUSTSEC-2026-0462"}
CHRONO_EXPIRES_ON = date(2027, 1, 1)
CHRONO_TEMPORARY_IDS = {"RUSTSEC-2026-0543"}
DALEK_EXPIRES_ON = date(2027, 1, 1)
DALEK_TEMPORARY_IDS = {"RUSTSEC-2026-0620"}
LIBCRUX_EXPIRES_ON = date(2027, 3, 31)
LIBCRUX_TEMPORARY_IDS = {"RUSTSEC-2026-0173"}


def expired_ignores(policy, today):
    ignored = {
        entry if isinstance(entry, str) else entry.get("id")
        for entry in policy["advisories"].get("ignore", [])
    }
    expired = ignored & TEMPORARY_IDS if today >= EXPIRES_ON else set()
    if today >= MCP_EXPIRES_ON:
        expired |= ignored & MCP_TEMPORARY_IDS
    if today >= CHRONO_EXPIRES_ON:
        expired |= ignored & CHRONO_TEMPORARY_IDS
    if today >= DALEK_EXPIRES_ON:
        expired |= ignored & DALEK_TEMPORARY_IDS
    if today >= LIBCRUX_EXPIRES_ON:
        expired |= ignored & LIBCRUX_TEMPORARY_IDS
    return sorted(expired)


if __name__ == "__main__":
    policy = tomllib.loads((Path(__file__).resolve().parents[1] / "deny.toml").read_text())
    expired = expired_ignores(policy, datetime.now(timezone.utc).date())
    if expired:
        print(f"Expired advisory exceptions: {', '.join(expired)}", file=sys.stderr)
        sys.exit(1)
