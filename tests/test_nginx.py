import os
import subprocess
import tempfile
import unittest
import socket
import time
from pathlib import Path
from urllib.request import urlopen, Request
def render(policy):
    return subprocess.check_output(['php', str(Path(__file__).with_name('template.php')),policy['mode']],text=True)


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
                self.assertEqual(read("/news", **{"Cache-Control":"max-age=0"}),"HIT")
                self.assertEqual(read("/news", **{"Cache-Control":"no-store"}),"BYPASS")
                self.assertEqual(read("/news",Cookie="wordpress_logged_in_1=x"),"BYPASS")
                self.assertEqual(read("/news",Authorization="Bearer demo"),"BYPASS")
                for path in ["/special","/inquiry/","/application/step","/wp-json/contact-form-7/v1/","/sub/wp-admin/admin-ajax.php","/wp-admin/","/news?preview=1","/checkout/"]:
                    self.assertEqual(read(path),"BYPASS")
                for path in ("/wp-json/contact-form-7/v1/contact-forms/1/feedback", "/news"):
                    with urlopen(Request(f"http://127.0.0.1:{proxy}"+path,data=b"test"),timeout=3) as response:
                        self.assertNotEqual(response.headers["X-Cache"], "HIT")
                self.assertEqual(read("/news"),"HIT")
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_basic(self):
        from urllib.error import HTTPError
        origin, proxy = port(), port()
        config = subprocess.check_output(['php', str(Path(__file__).with_name('basic.php'))], text=True)
        config = config.replace('https://127.0.0.1:8443', f'http://127.0.0.1:{origin}')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'logs').mkdir()
            (root / 'nginx.conf').write_text(f"""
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
    server {{
        listen 127.0.0.1:{origin};
        if ($http_authorization != "Basic YTpi") {{return 401;}}
        location = /wp-content/plugins/wp-nginxui-assist/includes/check-basic.php {{
            add_header X-WPCTL-Revision "test";
            return 204;
        }}
        location / {{return 200 "public:$http_cookie";}}
    }}
    server {{
        listen 127.0.0.1:{proxy};
        {config}
    }}
}}
""")
            proc = subprocess.Popen([os.environ['TEST_NGINX'], '-p', tmp+'/', '-c', 'nginx.conf', '-e', 'stderr'])
            try:
                for _ in range(100):
                    try:
                        with socket.create_connection(('127.0.0.1',proxy), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.02)
                def read(auth='Basic YTpi', path='/page', **headers):
                    if auth:
                        headers['Authorization']=auth
                    with urlopen(Request(f'http://127.0.0.1:{proxy}{path}',headers=headers),timeout=3) as r:
                        return r.headers['X-WPCTL-Cache'],r.read()
                cookie='wordpress_logged_in_demo=1'
                self.assertEqual(read(Cookie=cookie,**{'X-WPCTL-View':'public'}),('MISS',b'public:'))
                self.assertEqual(read(),('HIT',b'public:'))
                self.assertEqual(read(Cookie=cookie),('BYPASS',b'public:'+cookie.encode()))
                for path in ['/wp-content/themes/demo/app.css?ver=2','/wp-content/plugins/demo/bundle.js','/wp-content/uploads/2025/02/test.png']:
                    self.assertEqual(read(path=path,Cookie=cookie),('MISS',b'public:'))
                    self.assertEqual(read(path=path),('HIT',b'public:'))
                    self.assertEqual(read(path=path,Cookie=cookie),('HIT',b'public:'))
                    with self.assertRaises(HTTPError) as exc:
                        read(None,path)
                    self.assertEqual(exc.exception.code,401)
                    exc.exception.close()
                for path in ['/wp-admin/admin.php','/wp-content/uploads/private/doc.png','/wp-content/themes/demo/app.css?preview=1']:
                    self.assertEqual(read(path=path,Cookie=cookie)[0],'BYPASS')
                for path in ['/wp-content/themes/club/personal.css','/wp-content/uploads/2025/02/private/secret.png']:
                    self.assertEqual(read(path=path,Cookie=cookie),('BYPASS',b'public:'+cookie.encode()))
                for auth in [None,'Basic YTpj']:
                    with self.assertRaises(HTTPError) as exc:
                        read(auth)
                    self.assertEqual(exc.exception.code,401)
                    exc.exception.close()
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_public_assets(self):
        self.check_assets(False)

    def test_refresh(self):
        self.check_assets(True)

    def test_swr(self):
        self.check_assets(True, True)

    def check_assets(self, refresh, swr=False):
        import shutil
        from contextlib import ExitStack
        from urllib.error import HTTPError
        origin, proxy = port(), port()
        config = subprocess.check_output(['php', str(Path(__file__).with_name('public.php'))]+(['swr' if swr else 'refresh'] if refresh else []), text=True)
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            (root / 'logs').mkdir()
            plugin = root / 'wp-content/plugins/wp-nginxui-assist/includes'
            plugin.mkdir(parents=True)
            for name in ('static.php', 'public-revision.php','refresh-ticket.php'):
                shutil.copy(Path(__file__).resolve().parents[1] / 'includes' / name, plugin)
            mapping=''
            if refresh:
                while config.startswith('map '):
                    block,config=config.split('}\n',1)
                    mapping+=block+'}\n'
            gate = plugin / 'public-revision.php'
            gate.write_text(gate.read_text().replace('<?php','<?php file_put_contents(__DIR__."/calls","x",FILE_APPEND); if(is_file(__DIR__."/fault")){http_response_code((int)file_get_contents(__DIR__."/fault"));exit;}',1))
            (root / 'router.php').write_text('''<?php
if ($_SERVER['REQUEST_URI']==='/wp-content/themes/test/slow.css') {
    header('X-Accel-Expires: 1');
    if (file_exists('update')) {
        header('X-Accel-Expires: 30');
        touch('started');
        usleep(1200000);
        echo 'new';
    } else echo 'old';
    exit;
}
return false;
''')
            (root / 'nginx.conf').write_text(f"""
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
    {mapping}
    server {{
        listen 127.0.0.1:{proxy};
        {"" if swr else "error_page 403 =200 /forbidden;"}
        location = /forbidden {{ return 200 'denied'; }}
        {config.replace('127.0.0.1:8443', f'127.0.0.1:{origin}')}
    }}
}}
""")
            for number, cmd in [(origin, ['php','-d','opcache.enable_cli=0','-S', f'127.0.0.1:{origin}', 'router.php']),
                                (proxy, [os.environ['TEST_NGINX'],'-p',str(root)+'/', '-c','nginx.conf','-e','stderr'])]:
                proc = stack.enter_context(subprocess.Popen(cmd, cwd=root, stderr=subprocess.DEVNULL))
                stack.callback(proc.terminate)
                for _ in range(100):
                    self.assertIsNone(proc.poll())
                    try:
                        with socket.create_connection(('127.0.0.1',number),timeout=.2):
                            break
                    except OSError:
                        time.sleep(.02)
            def get(path, cookie=False, **extra):
                headers = {'Cookie':'wordpress_logged_in_demo=yes'} if cookie else {}
                headers.update(extra)
                with urlopen(Request(f'http://127.0.0.1:{proxy}/{path}',headers=headers),timeout=3) as r:
                    return r.headers['X-WPCTL-Cache'], r.read()
            import hashlib
            (root / 'news').mkdir()
            article = root / 'news/index.php'
            article.write_text('<?php echo "first";')
            self.assertEqual(get('news/'), ('MISS', b'first'))
            self.assertEqual(get('news/'), ('HIT', b'first'))
            article.write_text('<?php echo "after";')
            self.assertEqual(get('news/', True), ('BYPASS', b'after'))
            self.assertEqual(get('news/'), ('HIT', b'first'))
            cache = root / 'wp-content/cache/wpctl'
            cache.mkdir(parents=True)
            (cache / hashlib.sha256(b'/news/').hexdigest()).write_text('1'*32)
            if refresh:
                from concurrent.futures import ThreadPoolExecutor
                self.assertEqual(get('news/'),('HIT', b'first'))
                self.assertFalse((plugin / 'calls').exists())
                if swr:
                    with self.assertRaises(HTTPError) as denied:
                        get('news/', **{'X-WPCTL-Rebuild':'f'*64})
                    self.assertEqual(denied.exception.code,403)
                    denied.exception.close()
                else:
                    # Only the outer 403 may use the site's custom page.
                    self.assertEqual(get('news/', **{'X-WPCTL-Rebuild':'f'*64})[1], b'denied')
                tickets=cache/'tickets'
                tickets.mkdir()
                nonce='a'*64
                (tickets/('refresh-'+hashlib.sha256((nonce+'\n/news/').encode()).hexdigest())).touch()
                headers={'X-WPCTL-Rebuild':nonce}
                article.write_text('<?php http_response_code(503);')
                with self.assertRaises(HTTPError) as failed:
                    get('news/',**headers)
                self.assertEqual(failed.exception.code,503)
                failed.exception.close()
                self.assertEqual(get('news/'),('HIT',b'first'))
                article.write_text('<?php touch(__DIR__."/started");usleep(1200000);echo "after";')
                with ThreadPoolExecutor() as pool:
                    future=pool.submit(get,'news/',**headers)
                    for _ in range(100):
                        if (root/'news/started').exists():break
                        time.sleep(.01)
                    self.assertTrue((root/'news/started').exists())
                    self.assertEqual(get('news/'),('HIT',b'first'))
                    self.assertFalse(future.done())
                    self.assertEqual(future.result(),('BYPASS',b'after'))
            else:
                self.assertEqual(get('news/'), ('MISS', b'after'))
            self.assertEqual(get('news/'), ('HIT', b'after'))
            if refresh:
                (root / 'restricted').mkdir()
                (root / 'restricted/index.php').write_text('<?php header("Cache-Control: private, no-store"); echo "test";')
                with urlopen(f'http://127.0.0.1:{proxy}/restricted/') as r:
                    self.assertEqual(r.headers.get_all('Cache-Control'), ['private, no-store'])
                for name, policy in [('sample.js','no-cache'),('bundle.1234567890abcdef.js','immutable'),('sample.js?ver=12','no-cache')]:
                    loc='wp-content/themes/test/'+name
                    file=root / loc.split('?')[0]
                    file.parent.mkdir(parents=True,exist_ok=True)
                    file.write_bytes(b'test')
                    with urlopen(f'http://127.0.0.1:{proxy}/{loc}') as r:
                        self.assertEqual(len(r.headers.get_all('Cache-Control')),1)
                        self.assertIn(policy,r.headers.get('Cache-Control',''))
            fault = plugin / 'fault'
            path = 'wp-content/themes/test/failure.css?ver=1'
            file = root / path.split('?')[0]
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(b'old')
            self.assertEqual(get(path), ('MISS', b'old'))
            file.write_bytes(b'new')
            for code in [404, 429, 500, 502, 503, 504]:
                fault.write_text(str(code))
                self.assertEqual(get(path), ('HIT', b'old') if swr else ('BYPASS', b'new'), code)
                if refresh:
                    with self.assertRaises(HTTPError) as failed:
                        get('news/', **{'X-WPCTL-Rebuild':'f'*64})
                    self.assertEqual(failed.exception.code, 500)
                    failed.exception.close()
            if swr:
                (plugin/'calls').unlink()
                self.assertEqual(get(path+'2'), ('MISS', b'new'))
                self.assertEqual(get(path), ('HIT', b'old'))
                self.assertEqual(get(path, Authorization='Bearer test'), ('BYPASS', b'new'))
                self.assertEqual(get(path, **{'Cache-Control':'no-cache'}), ('BYPASS', b'new'))
                slow = 'wp-content/themes/test/slow.css'
                self.assertEqual(get(slow), ('MISS', b'old'))
                (root/'update').touch()
                time.sleep(2.1)
                start = time.monotonic()
                self.assertEqual(get(slow), ('STALE', b'old'))
                elapsed = time.monotonic()-start
                self.assertLess(elapsed, 0.8)
                for _ in range(100):
                    if (root/'started').exists(): break
                    time.sleep(.01)
                self.assertTrue((root/'started').exists())
                self.assertEqual(get(slow), ('UPDATING', b'old'))
                time.sleep(1.3)
                self.assertEqual(get(slow), ('HIT', b'new'))
                self.assertFalse((plugin/'calls').exists())
                print(f'STALE in {elapsed*1000:.1f} ms (origin 1200 ms)')
            fault.unlink()
            if not swr:
                self.assertEqual(get(path), ('MISS', b'new'))
            for ext in ([] if swr else ['png','css','js']):
                path = 'wp-content/uploads/2026/12/sample.' + ext
                file = root / path
                file.parent.mkdir(parents=True,exist_ok=True)
                file.write_bytes(b'old')
                stamp = file.stat().st_mtime
                self.assertEqual(get(path), ('MISS', b'old'))
                self.assertEqual(get(path), ('HIT', b'old'))
                file.write_bytes(b'new')
                os.utime(file,(stamp,stamp))
                self.assertEqual(get(path,True), ('MISS', b'new'))
                self.assertEqual(get(path), ('HIT', b'new'))
                file.unlink()
                with self.assertRaises(HTTPError) as err:
                    get(path)
                self.assertEqual(err.exception.code,404)
                err.exception.close()
            for path in ['wp-content/uploads/private/img.png','wp-content/uploads/2026/12/private/img.png','wp-admin/index.html','wp-content/themes/club/demo.css']:
                (root / path).parent.mkdir(parents=True,exist_ok=True)
                (root / path).write_bytes(b'file')
                for logged in (True,False):
                    self.assertEqual(get(path,logged)[0],'BYPASS')
