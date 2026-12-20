import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import src.f2b_manager as manager


class AllowlistTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "99-local-allowlist.local"
        self.path.write_text(
            "# managed\n[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 192.0.2.10 198.51.100.0/24\n",
            encoding="utf-8",
        )
        self.original = manager.ALLOWLIST
        manager.ALLOWLIST = self.path

    def tearDown(self):
        manager.ALLOWLIST = self.original
        self.temp.cleanup()

    def test_reads_only_ignoreip_entries(self):
        self.assertEqual(
            manager.read_allowlist(),
            ["127.0.0.0/8", "192.0.2.10/32", "198.51.100.0/24", "::1/128"],
        )

    def test_allowlist_content_has_valid_default_section(self):
        content = manager._allowlist_content(["192.0.2.10/32"])
        self.assertIn("[DEFAULT]\n", content)
        self.assertIn("ignoreip = 127.0.0.1/8 ::1 192.0.2.10/32", content)

    def test_invalid_jail_name_is_rejected(self):
        with self.assertRaises(manager.ManagerError):
            manager.validate_jail_name("../../sshd")

    def test_valid_jail_name_is_returned(self):
        self.assertEqual(manager.validate_jail_name("sshd-custom"), "sshd-custom")

    @patch("src.f2b_manager.run")
    def test_failed_validation_rolls_back_file(self, mocked_run):
        mocked_run.side_effect = [
            manager.ManagerError("invalid config"),
            None,
        ]
        original = self.path.read_text(encoding="utf-8")
        with self.assertRaises(manager.ManagerError):
            manager.write_allowlist(["192.0.2.20/32"])
        self.assertEqual(self.path.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
