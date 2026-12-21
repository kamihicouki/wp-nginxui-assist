"""One instance per trusted site. Bind to loopback behind an HTTPS proxy."""
import hashlib
import hmac
import json
import os
import re
import subprocess
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def fetch(url, data=None, token=None):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if data is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    req = Request(url, data=data, headers=headers)
    with build_opener(NoRedirect).open(req, timeout=8) as resp:
        return json.loads(resp.read(2097152))


def revision(text):
    return hashlib.sha256(text.encode()).hexdigest()


def render(policy):
    mode = policy["mode"]
    ttl = policy["minutes"]
    if mode not in ("proxy", "fastcgi") or type(ttl) is not int or not 1 <= ttl <= 1440:
        raise ValueError("Invalid policy")
    paths = policy.get("exclude", [])
    if not isinstance(paths, list) or len(paths) > 64:
        raise ValueError("Invalid exclusions")
    rules = [
        "# wp-nginxui-ctl v1",
        "set $wpctl_skip 0;",
        'if ($request_method !~ "^(GET|HEAD)$") { set $wpctl_skip 1; }',
        'if ($http_authorization != "") { set $wpctl_skip 1; }',
        'if ($http_cookie ~* "(wordpress_|wp-postpass_|comment_author_|woocommerce_|wp_woocommerce_session_|PHPSESSID)") { set $wpctl_skip 1; }',
        'if ($args != "") { set $wpctl_skip 1; }',
        'if ($uri ~* "/(wp-admin|wp-login[.]php|wp-json|xmlrpc[.]php|cart|checkout|my-account)(/|$)") { set $wpctl_skip 1; }',
    ]
    for path in paths:
        if not re.fullmatch(r"/[a-zA-Z0-9_/-]{1,180}", path):
            raise ValueError("Invalid path")
        rules.append('if ($uri ~* "^' + path + '") { set $wpctl_skip 1; }')
    rules += [
        f"{mode}_cache_bypass $wpctl_skip $http_cache_control;",
        f"{mode}_no_cache $wpctl_skip $http_cache_control $upstream_http_set_cookie;",
        f"{mode}_cache_valid 200 {ttl}m;",
    ]
    return "\n".join(rules) + "\n"


class Site:
    def __init__(self, cfg):
        self.cfg = cfg
        keys = list(cfg.get("keys", {}).values())
        if len(set(keys)) != len(keys) or any(len(k) < 32 for k in keys):
            raise ValueError("Use unique per-operation credentials")
        self.backup = Path(cfg["journal"])
        url = urlsplit(cfg["api"])
        if url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1")):
            raise ValueError("Use local or HTTPS API")
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", cfg["site"]):
            raise ValueError("Invalid site")
        self.path = "wpctl/" + cfg["site"] + ".conf"

    def api(self, route, body=None):
        return fetch(self.cfg["api"].rstrip("/") + "/" + route, body, self.cfg["token"])

    def read(self):
        content = self.api("config?" + urlencode({"path": self.path}))["content"]
        if not content.startswith("# wp-nginxui-ctl v1\n"):
            raise RuntimeError("Unmanaged file")
        return content

    def write(self, content):
        directory = self.cfg.get("managed_directory")
        if directory is not None:
            root = Path(directory)
            target = root / (self.cfg["site"] + ".conf")
            if (not root.is_absolute() or target.is_symlink() or not target.is_file()
                    or not content.startswith("# wp-nginxui-ctl v1\n")
                    or target.read_text() != self.read()):
                raise RuntimeError("Managed file mismatch")
            with tempfile.NamedTemporaryFile(mode="w", dir=root, delete=False) as tmp:
                name = tmp.name
                try:
                    tmp.write(content)
                    tmp.flush()
                    os.fchmod(tmp.fileno(), target.stat().st_mode & 0o644)
                    os.fsync(tmp.fileno())
                    os.replace(name, target)
                finally:
                    Path(name).unlink(missing_ok=True)
            if self.read() != content:
                raise RuntimeError("Readback failed")
            for route in ("nginx/test", "nginx/reload"):
                if self.api(route, {}).get("level") != -1:
                    raise RuntimeError("Nginx UI rejected " + route)
            return
        self.api("config", {"path": self.path, "content": content})
        if self.read() != content:
            raise RuntimeError("Readback failed")

    def healthy(self):
        # The operator supplies an independent, site-specific probe.
        return subprocess.run([self.cfg["probe"]], timeout=15, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

    def recover(self):
        if not self.backup.exists():
            return
        record = json.loads(self.backup.read_text())
        current = self.read()
        if current == record["new"]:
            self.write(record["old"])
        elif current == record["old"] and "managed_directory" in self.cfg:
            # 復旧中の停止で、ディスクだけ旧設定に戻っている場合も再検証する。
            self.write(record["old"])
        elif current != record["old"]:
            raise RuntimeError("External edit; manual recovery required")
        if not self.healthy():
            raise RuntimeError("Recovery probe failed")
        self.backup.unlink()

    def run(self, op, data):
        # サーバー管理者専用。秘密値を含む元のレスポンスは返さない。
        resources = {"sites": "sites", "certificates": "certs", "logs": "nginx_logs",
                     "upstreams": "upstreams", "nodes": "nodes"}
        if op in resources and self.cfg.get("server_admin") is True:
            rows = self.api(resources[op])
            if isinstance(rows, dict):
                rows = rows["data"]
            if not isinstance(rows, list):
                raise ValueError("Unexpected response")
            allowed = ("id", "name", "status", "enabled", "domain", "expires_at", "type")
            return {"resource": op, "items": [
                {k: row[k] for k in allowed if isinstance(row.get(k), (str, int, bool))}
                for row in rows[:100] if isinstance(row, dict)]}
        if op == "status":
            return {"revision": revision(self.read()), "pending": self.backup.exists(),
                    "purge": bool(self.cfg.get("purge")), "mode": self.cfg["mode"]}
        if self.backup.exists():
            raise RuntimeError("Unresolved previous change")
        if op in ("purge", "purge_all"):
            path = data.get("path", "")
            if op == "purge" and (not re.fullmatch(r"/[A-Za-z0-9_./%~-]*", path)
                                  or path.startswith("//") or ".." in path):
                raise ValueError("Invalid URI")
            args = [self.cfg["purge"], op] + ([path] if op == "purge" else [])
            subprocess.run(args, timeout=20, check=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"status": "purged"}
        if op not in ("preview", "apply") or data["mode"] != self.cfg["mode"]:
            raise ValueError("Unknown operation or mode")
        old = self.read()
        paths = data.get("exclude", [])
        if not isinstance(paths, list):
            raise ValueError("Invalid exclusions")
        exclusions = list(dict.fromkeys(self.cfg.get("mandatory_exclude", []) + paths))
        new = render(dict(data, exclude=exclusions))
        if op == "preview":
            return {"revision": revision(old), "before": old, "after": new}
        if data.get("proposed", revision(new)) != revision(new):
            raise RuntimeError("Preview changed")
        if data["revision"] != revision(old) or not self.healthy():
            raise RuntimeError("Stale preview or unhealthy site")
        if new == old:
            return {"status": "unchanged"}
        with self.backup.open("x") as out:
            json.dump({"old": old, "new": new}, out)
            out.flush()
            os.fsync(out.fileno())
        try:
            if self.read() != old:
                raise RuntimeError("External edit")
            self.write(new)
            if not self.healthy():
                raise RuntimeError("Health check failed")
        except Exception:
            self.recover()
            return {"status": "rolled_back"}
        self.backup.unlink()
        return {"status": "applied", "revision": revision(new)}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        site = self.server.site
        op = self.path.lstrip("/")
        key = site.cfg["keys"].get(op)
        if not key or not hmac.compare_digest(self.headers.get("Authorization", "").encode(),
                                               ("Bearer " + key).encode()):
            return self.send_error(403)
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 65536:
            return self.send_error(400)
        self.connection.settimeout(10)
        try:
            result = site.run(op, json.loads(self.rfile.read(size)))
        except Exception as exc:
            self.log_error("operation failed: %s", type(exc).__name__)
            result = {"status": "recovery_required" if site.backup.exists() else "rejected"}
        payload = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def log_request(self, code="-", size="-"):
        self.log_message("POST %s", code)


if __name__ == "__main__":
    os.umask(0o077)
    config = json.loads(Path(os.environ["WPCTL_CONFIG"]).read_text())
    server = HTTPServer(("127.0.0.1", config["port"]), Handler)
    server.site = Site(config)
    server.site.recover()
    server.serve_forever()
