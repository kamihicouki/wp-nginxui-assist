import os
import subprocess
import tempfile
import unittest
import socket
import time
from pathlib import Path
from urllib.request import urlopen, Request
from agent.control import Site, render, revision


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@unittest.skipUnless(os.getenv("TEST_NGINX"), "Set TEST_NGINX to an nginx binary")
class NginxTest(unittest.TestCase):
    def test_cache(self):
        origin, proxy = port(), port()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "logs").mkdir()
            (root / "proxy.conf").write_text(render(dict(mode="proxy", minutes=1, exclude=["/special","/inquiry","/application"])))
            (root / "fast.conf").write_text(render(dict(mode="fastcgi", minutes=1)))
            (root / "nginx.conf").write_text(f"""
daemon off;
pid logs/nginx.pid;
error_log logs/error.log;
events {{}}
http {{
  access_log off;
  client_body_temp_path body;
  proxy_temp_path proxy;
  fastcgi_temp_path fastcgi;
  scgi_temp_path scgi;
  uwsgi_temp_path uwsgi;
  proxy_cache_path cache keys_zone=demo:1m;
  server {{ listen 127.0.0.1:{origin}; return 200 "ok"; }}
  server {{
    listen 127.0.0.1:{proxy};
    location /fast/ {{ include fast.conf; fastcgi_pass 127.0.0.1:{origin}; }}
    location / {{
      include proxy.conf;
      proxy_cache demo;
      add_header X-Cache $upstream_cache_status;
      proxy_pass http://127.0.0.1:{origin};
    }}
  }}
}}
""")
            args = [os.environ["TEST_NGINX"], "-p", tmp + "/", "-c", "nginx.conf", "-e", "stderr"]
            subprocess.run(args + ["-t"], check=True)
            proc = subprocess.Popen(args)
            try:
                for _ in range(100):
                    try:
                        with socket.create_connection(("127.0.0.1",proxy),timeout=.2):
                            break
                    except OSError:
                        time.sleep(.02)
                def read(path, **headers):
                    with urlopen(Request(f"http://127.0.0.1:{proxy}" + path,headers=headers),timeout=3) as r:
                        self.assertEqual(r.read(),b"ok")
                        return r.headers["X-Cache"]
                self.assertEqual(read("/news"),"MISS")
                self.assertEqual(read("/news"),"HIT")
                self.assertEqual(read("/news",Cookie="wordpress_logged_in_1=x"),"BYPASS")
                self.assertEqual(read("/news",Authorization="Bearer demo"),"BYPASS")
                for path in ["/special","/inquiry/","/application/step","/wp-json/contact-form-7/v1/","/sub/wp-admin/admin-ajax.php","/wp-admin/","/news?preview=1","/checkout/"]:
                    self.assertEqual(read(path),"BYPASS")
                for path in ("/wp-json/contact-form-7/v1/contact-forms/1/feedback", "/news"):
                    with urlopen(Request(f"http://127.0.0.1:{proxy}"+path,data=b"test"),timeout=3) as response:
                        self.assertNotEqual(response.headers["X-Cache"], "HIT")
                self.assertEqual(read("/news"),"HIT")
                # API の呼び出しだけを置換し、実プロセスで検証・再読込と復旧を確認する。
                site = Site(dict(site="proxy", mode="proxy", api="http://localhost/api",
                                 managed_directory=tmp, journal=str(root / "journal")))
                config = root / "proxy.conf"
                old = config.read_text()
                def api(route, data=None):
                    if route.startswith("config?"):
                        return {"content": config.read_text()}
                    command = {"nginx/test": ["-t"], "nginx/reload": ["-s", "reload"]}[route]
                    subprocess.run(args + command, check=True)
                    return {"level": -1}
                site.api = api
                observed = []
                def probe():
                    updated = config.read_text() != old
                    expected = "BYPASS" if updated else "HIT"
                    for _ in range(100):
                        if read("/news") == expected:
                            observed.append(expected)
                            # 新設定で別の健全性条件を満たせない状況を再現する。
                            return not updated
                        time.sleep(.03)
                    return False
                site.healthy = probe
                policy = dict(mode="proxy", minutes=1, exclude=["/news"], revision=revision(old))
                self.assertEqual(site.run("apply", policy)["status"], "rolled_back")
                self.assertEqual(observed, ["HIT", "BYPASS", "HIT"])
                self.assertEqual(config.read_text(), old)
                self.assertFalse(site.backup.exists())
            finally:
                proc.terminate()
                proc.wait(timeout=5)
