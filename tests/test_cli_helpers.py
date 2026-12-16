"""CLI helpers that the mount commands rely on: update checks, stored tokens, binary lookup."""

import contextlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock


class TestCliHelpers(unittest.TestCase):
    def test_check_for_updates_handles_prereleases_and_final_versions(self):
        from accli import version_checker

        def _fake_urlopen(latest_ver):
            resp = mock.MagicMock()
            resp.status = 200
            resp.read.return_value = f'{{"info": {{"version": "{latest_ver}"}}}}'.encode("utf-8")
            cm = mock.MagicMock()
            cm.__enter__.return_value = resp
            return cm

        cases = [
            ("v2.3.0", "2.3.1rc1", True),
            ("2.3.1rc1", "2.3.1rc2", True),
            ("2.3.1rc2", "v2.3.1", True),
            ("v2.3.1", "2.3.1rc2", False),
            ("v2.3.1", "2.3.1", False),
        ]
        for current, latest, expected_update in cases:
            with mock.patch.object(version_checker.urllib.request, "urlopen", return_value=_fake_urlopen(latest)):
                has_update, returned_ver = version_checker.check_for_updates(current_version=current)
            self.assertEqual(has_update, expected_update, f"{current} vs {latest}")
            self.assertEqual(returned_ver, latest if expected_update else None)

    def test_token_getters_return_none_on_empty_db(self):
        from accli import token as token_mod

        with tempfile.TemporaryDirectory() as tmpdir:
            empty_db = str(Path(tmpdir) / "data.json")
            with mock.patch.object(token_mod, "get_db_path", return_value=empty_db):
                self.assertIsNone(token_mod.get_token())
                self.assertIsNone(token_mod.get_github_app_token())
                self.assertIsNone(token_mod.get_project_slug())
                self.assertIsNone(token_mod.get_server_url())

    def test_resolve_hf_mount_binary_cache_path_and_missing(self):
        import typer
        from accli import cli

        with tempfile.TemporaryDirectory() as tmpdir:
            cached = Path(tmpdir) / "hf-mount"
            cached.write_text("bin", encoding="utf-8")
            with mock.patch.object(cli.mount_downloader, "get_binary_path", return_value=cached):
                self.assertEqual(cli._resolve_hf_mount_binary("hf-mount"), cached)

            missing = Path(tmpdir) / "missing-bin"
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(cli.mount_downloader, "get_binary_path", return_value=missing))
                stack.enter_context(mock.patch("shutil.which", return_value=str(cached)))
                self.assertEqual(cli._resolve_hf_mount_binary("hf-mount"), cached)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(cli.mount_downloader, "get_binary_path", return_value=missing))
                stack.enter_context(mock.patch("shutil.which", return_value=None))
                with self.assertRaises(typer.Exit) as ctx:
                    cli._resolve_hf_mount_binary("hf-mount")
                self.assertEqual(ctx.exception.exit_code, 1)


if __name__ == "__main__":
    unittest.main()
