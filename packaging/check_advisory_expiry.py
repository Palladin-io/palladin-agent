"""Enforce the owner's time limits for temporary advisory exceptions."""

import os
import re
import sys
import tomllib
from datetime import date, datetime, timezone
from pathlib import Path

EXPIRES_ON = date(2026, 12, 8)
TEMPORARY_IDS = {"RUSTSEC-2026-0370", "RUSTSEC-2026-0371", "RUSTSEC-2026-0372"}
MCP_EXPIRES_ON = date(2026, 11, 25)
MCP_TEMPORARY_IDS = {"RUSTSEC-2026-0457", "RUSTSEC-2026-0462"}
CHRONO_EXPIRES_ON = date(2026, 12, 8)
CHRONO_TEMPORARY_IDS = {"RUSTSEC-2026-0543"}
CURVE_EXPIRES_ON = date(2027, 2, 1)
CURVE_TEMPORARY_IDS = {"RUSTSEC-2026-0620"}
# Settings that select the curve25519-dalek AVX-512 backend affected by RUSTSEC-2026-0620.
AVX512_BACKEND = re.compile(r"curve25519_dalek_backend|avx512|target-cpu\s*=\s*native", re.IGNORECASE)
RUSTFLAG_VARIABLES = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS")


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
    if today >= CURVE_EXPIRES_ON:
        expired |= ignored & CURVE_TEMPORARY_IDS
    return sorted(expired)


def avx512_backend_settings(root, environment):
    """Build settings that would make the RUSTSEC-2026-0620 exception unsound."""
    found = [name for name in RUSTFLAG_VARIABLES if AVX512_BACKEND.search(environment.get(name, ""))]
    candidates = [
        *root.glob(".cargo/config*"),
        *root.glob("runtime/.cargo/config*"),
        root / "runtime" / "Cargo.toml",
        *root.glob(".github/workflows/*.y*ml"),
    ]
    for path in candidates:
        if path.is_file() and AVX512_BACKEND.search(path.read_text()):
            found.append(path.relative_to(root).as_posix())
    return found


if __name__ == "__main__":
    policy = tomllib.loads((Path(__file__).resolve().parents[1] / "deny.toml").read_text())
    expired = expired_ignores(policy, datetime.now(timezone.utc).date())
    if expired:
        print(f"Expired advisory exceptions: {', '.join(expired)}", file=sys.stderr)
        sys.exit(1)
    avx512 = avx512_backend_settings(Path(__file__).resolve().parents[1], os.environ)
    if avx512:
        print(
            f"RUSTSEC-2026-0620 is excepted only while the AVX-512 backend is never built: {', '.join(avx512)}",
            file=sys.stderr,
        )
        sys.exit(1)
