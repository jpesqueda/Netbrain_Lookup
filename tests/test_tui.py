import unittest
from netbrain_lookup.engine import parse_args
from netbrain_lookup.tui import LookupApp

class TUITests(unittest.IsolatedAsyncioTestCase):
    async def test_mount_and_collapsible(self):
        app = LookupApp(parse_args([]))
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            widget = app.query_one("#s-summary")
            self.assertFalse(widget.collapsed)
            widget.collapsed = True
            await pilot.pause()
            self.assertTrue(widget.collapsed)
            self.assertTrue(app.query_one("#password").password)

    async def test_optional_output_and_auth_fields(self):
        app = LookupApp(parse_args(["--interactive","--auth-id","LAB-AUTH"]))
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            self.assertEqual(app.query_one("#output").value,"")
            self.assertEqual(app.query_one("#auth-id").value,"LAB-AUTH")
            self.assertTrue(app.query_one("#password").password)

    async def test_save_configuration_does_not_read_password(self):
        import tempfile
        from pathlib import Path
        from netbrain_lookup import config
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "local.yaml"
            app = LookupApp(parse_args(["--interactive","--url","https://netbrain.example.local"]))
            app.args.config_path = path
            async with app.run_test(size=(120,40)) as pilot:
                await pilot.pause()
                app.query_one("#username").value = "LAB-USER"
                app.query_one("#password").value = "SYNTHETIC-SECRET"
                app.save_configuration()
                self.assertEqual(config.load(path)["username"],"LAB-USER")
                self.assertNotIn("SYNTHETIC-SECRET",path.read_text())

    async def test_cli_table_never_collapses(self):
        from netbrain_lookup.results_view import ResultsApp
        from netbrain_lookup import engine
        from textual.widgets import Collapsible
        result={"rows":[engine.empty_row(engine.make_target("LAB-SW-01"),"found")],
                "output":"Not requested","log":"Not requested","elapsed":1,"errors":False}
        app=ResultsApp(result,[])
        async with app.run_test(size=(120,40)) as pilot:
            await pilot.pause()
            app.action_collapse_all()
            await pilot.pause()
            table=app.query_one("#results-table")
            self.assertEqual(table.row_count,1)
            self.assertFalse(any(isinstance(p,Collapsible) for p in table.ancestors))
            self.assertTrue(all(w.collapsed for w in app.query(Collapsible)))
