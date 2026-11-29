import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from netbrain_lookup import config, engine
from netbrain_lookup.cli import main

class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "config.yaml"
        p = patch.object(config, "default_path", return_value=self.path)
        p.start()
        self.addCleanup(p.stop)

    def test_create_no_overwrite(self):
        config.create(self.path)
        original = self.path.read_text()
        with self.assertRaises(FileExistsError):
            config.create(self.path)
        self.assertEqual(self.path.read_text(), original)
        self.assertNotIn("password:", original.lower())

    def test_defaults_and_override(self):
        config.save(self.path, {"url":"https://netbrain.example.local", "workers":20,
                                "search_mode":"fast", "insecure":True})
        a = engine.parse_args(["-ho","192.0.2.1"])
        self.assertEqual(a.url,"https://netbrain.example.local")
        self.assertEqual(a.workers,20)
        self.assertTrue(a.fast)
        self.assertTrue(a.insecure)
        b = engine.parse_args(["-ho","192.0.2.1","--workers","5","--standard","--secure"])
        self.assertEqual(b.workers,5)
        self.assertTrue(b.standard)
        self.assertFalse(b.fast)
        self.assertFalse(b.insecure)

    def test_custom_and_ignore(self):
        config.save(self.path, {"username":"LAB-DEFAULT"})
        other = self.path.parent / "custom.yaml"
        config.save(other, {"url":"https://other.example.local"})
        a=engine.parse_args(["--config",str(other)])
        self.assertIsNone(a.username)
        self.assertEqual(a.url,"https://other.example.local")
        self.assertIsNone(engine.parse_args(["--no-config"]).username)
        self.assertIsNone(engine.parse_args(["--demo"]).username)

    def test_reject_secrets_and_invalid_types(self):
        for data in ({"password":"secret"}, {"token":"secret"}, {"insecure":"false"},
                     {"workers":True}, {"url":"https://user:secret@example.local"}):
            with self.assertRaises(config.ConfigError):
                config.validate(data)

    def test_config_actions(self):
        self.assertEqual(main(["--init-config"]),0)
        self.assertEqual(main(["--init-config"]),2)
        self.assertEqual(main(["--show-config"]),0)

    def test_tls_override(self):
        config.save(self.path, {"ca_file":str(self.path.parent / "ca.pem")})
        a=engine.parse_args(["--insecure"])
        self.assertIsNone(a.ca_file)
        self.assertTrue(a.insecure)
