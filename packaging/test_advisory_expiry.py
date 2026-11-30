import tempfile
import unittest
from datetime import date
from pathlib import Path

from check_advisory_expiry import avx512_backend_settings, expired_ignores


class AdvisoryExpiryTests(unittest.TestCase):
    def test_mcp_exceptions_expire_after_november_24(self):
        for advisory in ("RUSTSEC-2026-0457", "RUSTSEC-2026-0462"):
            policy = {"advisories": {"ignore": [{"id": advisory}]}}
            with self.subTest(advisory=advisory):
                self.assertEqual(expired_ignores(policy, date(2026, 11, 24)), [])
                self.assertEqual(expired_ignores(policy, date(2026, 11, 25)), [advisory])

    def test_chrono_exception_expires_on_december_8(self):
        policy = {"advisories": {"ignore": [{"id": "RUSTSEC-2026-0543"}]}}
        self.assertEqual(expired_ignores(policy, date(2026, 12, 7)), [])
        self.assertEqual(expired_ignores(policy, date(2026, 12, 8)), ["RUSTSEC-2026-0543"])

    def test_exceptions_are_valid_only_before_deadline(self):
        for advisory in ("RUSTSEC-2026-0370", "RUSTSEC-2026-0371", "RUSTSEC-2026-0372"):
            for entry in (advisory, {"id": advisory, "reason": "approved"}):
                policy = {"advisories": {"ignore": [entry]}}
                with self.subTest(advisory=advisory, entry=entry):
                    self.assertEqual(expired_ignores(policy, date(2026, 12, 7)), [])
                    self.assertEqual(expired_ignores(policy, date(2026, 12, 8)), [advisory])
                    self.assertEqual(expired_ignores(policy, date(2026, 12, 15)), [advisory])

    def test_curve25519_exception_expires_on_february_1(self):
        policy = {"advisories": {"ignore": [{"id": "RUSTSEC-2026-0620"}]}}
        self.assertEqual(expired_ignores(policy, date(2027, 1, 31)), [])
        self.assertEqual(expired_ignores(policy, date(2027, 2, 1)), ["RUSTSEC-2026-0620"])

    def test_curve25519_exception_requires_no_avx512_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".github" / "workflows").mkdir(parents=True)
            workflow = root / ".github" / "workflows" / "build.yml"
            workflow.write_text("run: cargo build --release\n")
            self.assertEqual(avx512_backend_settings(root, {"RUSTFLAGS": "-D warnings"}), [])
            self.assertEqual(
                avx512_backend_settings(root, {"RUSTFLAGS": "-C target-cpu=native"}),
                ["RUSTFLAGS"],
            )
            workflow.write_text('RUSTFLAGS: --cfg curve25519_dalek_backend="avx512"\n')
            self.assertEqual(avx512_backend_settings(root, {}), [".github/workflows/build.yml"])

    def test_removing_temporary_exceptions_unblocks_future_builds(self):
        policy = {"advisories": {"ignore": [{"id": "RUSTSEC-2023-0071"}]}}
        self.assertEqual(expired_ignores(policy, date(2027, 1, 1)), [])
