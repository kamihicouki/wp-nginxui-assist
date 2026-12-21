import unittest
import tempfile
from pathlib import Path
from agent.control import Site, render, revision


class ControlTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.site = Site(dict(site='demo', api='http://localhost/api', mode='proxy',
                              journal=str(Path(tmp.name) / 'journal')))
        self.old = '# wp-nginxui-ctl v1\n'
        self.text = self.old
        self.site.api = self.api
        self.site.healthy = lambda: True
        self.policy = dict(mode='proxy', minutes=10, revision=revision(self.old))

    def api(self, route, data=None):
        if data:
            self.assertEqual(data['path'], 'wpctl/demo.conf')
            self.text = data['content']
        return {'content': self.text}

    def test_apply(self):
        self.assertEqual(self.site.run('preview', self.policy)['before'], self.old)
        self.assertEqual(self.site.run('apply', self.policy)['status'], 'applied')
        self.assertIn('proxy_cache_valid 200 10m;', self.text)
        with self.assertRaises(RuntimeError):
            self.site.run('apply', self.policy)

    def test_rollback(self):
        self.site.healthy = lambda: self.text == self.old
        self.assertEqual(self.site.run('apply', self.policy)['status'], 'rolled_back')
        self.assertEqual(self.text, self.old)
        self.assertFalse(self.site.backup.exists())

    def test_external_edit(self):
        def probe():
            if self.text == self.old:
                return True
            self.text = self.old + '# manual change'
            return False
        self.site.healthy = probe
        with self.assertRaises(RuntimeError):
            self.site.run('apply', self.policy)
        self.assertTrue(self.site.backup.exists())
        self.assertIn('manual change', self.text)

    def test_validation(self):
        for bad in [dict(minutes=True), dict(exclude=['/a;']), dict(mode='bad')]:
            with self.assertRaises(ValueError):
                render({**self.policy, **bad})
        self.assertIn('fastcgi_no_cache', render(dict(mode='fastcgi',minutes=1)))

    def test_inventory(self):
        self.site.api = lambda route: {'data':[{'name':'site','private_key':'never return'}]}
        with self.assertRaises(ValueError):
            self.site.run('certificates', {})
        self.site.cfg['server_admin'] = True
        self.assertEqual(self.site.run('certificates', {})['items'], [{'name':'site'}])


class MountedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.site = Site(dict(site="demo", api="http://localhost/api", mode="proxy",
                              journal=str(root / "journal"), mandatory_exclude=["/contact"],
                              managed_directory=str(root)))
        self.file = root / "demo.conf"
        self.old = "# wp-nginxui-ctl v1\n"
        self.file.write_text(self.old)
        self.calls = []
        self.reject = None
        self.site.healthy = lambda: True
        self.site.api = self.api
        self.policy = dict(mode="proxy", minutes=5, revision=revision(self.old))
        self.after = self.site.run("preview", self.policy)["after"]
        self.policy["proposed"] = revision(self.after)

    def api(self, route, data=None):
        if route.startswith("config?"):
            return {"content": self.file.read_text()}
        self.calls.append(route)
        return {"level": 1 if self.file.read_text() != self.old and route == self.reject else -1}

    def test_mounted_apply(self):
        self.assertIn("^/contact", self.after)
        self.assertEqual(self.site.run("apply", self.policy)["status"], "applied")
        self.assertEqual(self.calls, ["nginx/test", "nginx/reload"])
        self.assertEqual(self.file.read_text(), self.after)

    def test_preview_drift(self):
        self.site.cfg["mandatory_exclude"].append("/extra")
        with self.assertRaises(RuntimeError):
            self.site.run("apply", self.policy)
        self.assertFalse(self.calls)
        self.assertEqual(self.file.read_text(), self.old)

    def test_validation_and_reload_failure(self):
        for route in ("nginx/test", "nginx/reload"):
            self.reject = route
            self.calls.clear()
            self.assertEqual(self.site.run("apply", self.policy)["status"], "rolled_back")
            self.assertEqual(self.calls[-2:], ["nginx/test", "nginx/reload"])
            self.assertEqual(self.calls.count("nginx/reload"), 1 if route == "nginx/test" else 2)
            self.assertEqual(self.file.read_text(), self.old)
            self.assertFalse(self.site.backup.exists())

    def test_interrupted_restore(self):
        import json
        self.site.backup.write_text(json.dumps({"old": self.old, "new": self.after}))
        self.site.healthy = lambda: False
        with self.assertRaises(RuntimeError):
            self.site.recover()
        self.assertTrue(self.site.backup.exists())
        self.site.healthy = lambda: True
        self.site.recover()
        self.assertEqual(self.calls, ["nginx/test", "nginx/reload"] * 2)
        self.assertFalse(self.site.backup.exists())
