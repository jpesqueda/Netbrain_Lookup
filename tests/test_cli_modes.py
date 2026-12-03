"""Ensure ordinary CLI lookups never load or launch Textual."""
import builtins
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from netbrain_lookup import cli, config, engine

class CLIModeTests(unittest.TestCase):
    def test_cli_never_imports_textual_or_tui(self):
        real_import = builtins.__import__
        def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "textual" or name.startswith("textual.") or name in ("tui", "results_view", "netbrain_lookup.tui", "netbrain_lookup.results_view"):
                raise AssertionError("CLI attempted an interactive import")
            return real_import(name, globals, locals, fromlist, level)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            # Test an actual pre-1.0.4 configuration, not a normalized save.
            path.write_text("view: blocks\n", encoding="utf-8")
            cases = [
                ["-ho", "192.0.2.10"],
                ["-ho", "aabb.ccdd.eeff"],
                ["-ho", "LAB-SW-01"],
                ["-hf", "hosts.txt"],
                ["-ho", "LAB-SW-01", "--view", "blocks"],
                ["-ho", "LAB-SW-01", "--non-interactive"],
            ]
            for case in cases:
                with self.subTest(case=case), patch.object(config,"default_path",return_value=path), patch.object(cli,"execute",return_value=0) as run, patch.object(builtins,"__import__",side_effect=guarded_import), patch("sys.stdin.isatty",return_value=True), patch("sys.stdout.isatty",return_value=True):
                    self.assertEqual(cli.main(case),0)
                    run.assert_called_once()
                    self.assertEqual(run.call_args.args[0].view,"classic")

    def test_legacy_view_is_normalized(self):
        self.assertEqual(config.validate({"view":"blocks"})["view"],"classic")
        self.assertEqual(engine.parse_args(["--no-config","--view","blocks","-ho","LAB-SW-01"]).view,"classic")
