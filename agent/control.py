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
from urllib.error import HTTPError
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
        self.domain = cfg.get("domain", "")
        if "domain" in cfg:
            if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", self.domain):
                raise ValueError("Invalid domain")
            ui = urlsplit(cfg["ui"])
            if ui.scheme != "https" or not ui.hostname or ui.username or ui.query or ui.fragment:
                raise ValueError("Invalid UI address")
            if cfg.get("server_admin") or set(cfg["keys"]) - {"status","preview","apply","purge"}:
                raise ValueError("Site scope only")
        self.path = "wpctl/" + (cfg["site"] + "/" if self.domain else "") + cfg["site"] + ".conf"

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
            # Nginx UI は連続 reload を制限する。待機後は対象と構文を再確認する。
            for attempt in range(3):
                if self.read() != content or self.api("nginx/test", {}).get("level") != -1:
                    raise RuntimeError("Nginx UI validation failed")
                try:
                    result = self.api("nginx/reload", {})
                except HTTPError as exc:
                    if exc.code != 429 or attempt == 2:
                        raise
                    delay = int(exc.headers.get("Retry-After", "2"))
                    if not 0 <= delay <= 10:
                        raise
                    exc.close()
                    time.sleep(max(1,delay))
                    continue
                if result.get("level") != -1:
                    raise RuntimeError("Nginx UI reload failed")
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

    def inventory(self, op, data):
        if self.cfg.get("server_admin") is not True:
            raise ValueError("Administrator scope required")
        if op == "renewal":
            if self.backup.exists():
                raise RuntimeError("Recovery required")
            key = data["item"]
            enabled = data["enabled"]
            if (not re.fullmatch(r"[1-9][0-9]{0,18}", key) or type(enabled) is not bool
                    or key not in self.cfg.get("renewal_ids", [])):
                raise ValueError("Certificate not delegated")
            route = "certs/" + key
            self.api(route + "/auto_renewal", {"enabled": enabled})
            if self.api(route)["auto_cert"] != (1 if enabled else -1):
                raise RuntimeError("Renewal readback failed")
            return {"id": key, "auto_renewal": enabled}
        if op == "upstream_preview":
            name, method, addresses = data["item"], data["method"], data["servers"]
            if (not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,63}", name)
                    or method not in ("round_robin","least_conn","ip_hash","random")
                    or not isinstance(addresses,list) or not 1 <= len(addresses) <= 32):
                raise ValueError("Invalid upstream")
            for address in addresses:
                if (not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}:[1-9][0-9]{0,4}",address)
                        or int(address.split(":")[1]) > 65535):
                    raise ValueError("Invalid server")
            payload = dict(name=name, method=method, servers=[{"address":a} for a in addresses])
            return {"preview": self.api("upstream/preview",payload)["content"]}
        routes = {"sites": "sites", "certificates": "certs", "logs": "nginx_logs",
                  "upstreams": "upstreams", "nodes": "nodes"}
        page = data.get("page", 1)
        if type(page) is not int or not (0 if op == "log_report" else 1) <= page <= 10000:
            raise ValueError("Invalid page")
        if op == "log_report":
            kind = data["kind"]
            if kind not in ("access", "error"):
                raise ValueError("Unknown log")
            response = self.api("nginx_log/page?page=" + str(page), {"type": kind})
            # ログ本文・IP・クエリ・認証情報は WordPress へ送らない。
            lines = response["content"].splitlines()
            pattern = (r'"([A-Z]+) [^"]+ HTTP/[\d.]+" (\d{3}) ' if kind == "access"
                       else r'\[(emerg|alert|crit|error|warn|notice|info|debug)\]')
            counts = {}
            for line in lines:
                match = re.search(pattern, line)
                label = " ".join(match.groups()) if match else "other"
                counts[label] = counts.get(label, 0) + 1
            return {"kind": kind, "page": response.get("page"), "lines": len(lines), "counts": counts}
        route = routes[op]
        key = data.get("item", "")
        if key:
            valid = r"[1-9][0-9]{0,18}" if op in ("certificates", "nodes") else r"[a-zA-Z0-9_-]{1,100}"
            if op not in ("certificates", "nodes", "upstreams") or not re.fullmatch(valid, key):
                raise ValueError("Invalid resource")
            rows = [self.api(route + "/" + key)]
        else:
            paged = op in ("certificates", "nodes")
            if paged:
                route += "?" + urlencode({"page":page, "page_size":25})
            payload = self.api(route)
            rows = payload.get("data") if isinstance(payload, dict) else payload
            if isinstance(payload,dict) and "data" not in payload:
                raise ValueError("Missing resource collection")
            if rows is None:
                rows = []
            if not isinstance(rows, list):
                raise ValueError("Unexpected response")
            if op == "upstreams" and isinstance(payload, dict):
                rows = rows + [dict(row, external=True) for row in payload.get("external") or []]
            if not paged:
                rows = rows[(page-1)*25:page*25]
        allowed = ("id", "name", "status", "enabled", "domain", "expires_at", "type", "auto_renewal", "method", "auto_cert", "state", "days_left", "renew_at",
                   "renewal_method", "renewal_failed", "credential_status", "connection_error_code",
                   "auth_upgrade_status", "accept_plugin_sync", "auth_method", "last_credential_use_at",
                   "not_before", "not_after", "issuer", "index_status", "document_count", "size",
                   "version", "last_online", "online", "external", "algorithm", "weight", "backup",
                   "down", "max_fails", "fail_timeout", "last_seen", "days_remaining", "is_expired")
        def safe(row):
            return {k: row[k] for k in allowed if isinstance(row.get(k), (str, int, bool))}
        items = []
        for row in rows[:25]:
            if not isinstance(row, dict):
                continue
            item = safe(row)
            if isinstance(row.get("domains"), list):
                item["domains"] = [x for x in row["domains"][:20] if isinstance(x,str)]
            if isinstance(row.get("used_by"),list):
                item["usage_count"] = len(row["used_by"])
            for name in ("overview", "info", "config", "certificate_info"):
                if isinstance(row.get(name),dict):
                    item[name] = safe(row[name])
            servers = row.get("servers")
            if servers is None and isinstance(row.get("config"),dict):
                servers = row["config"].get("servers")
            if isinstance(servers,list):
                item["servers"] = []
                for server in servers[:50]:
                    if not isinstance(server,dict):
                        continue
                    result = safe(server)
                    address = server.get("address")
                    if isinstance(address,str) and re.fullmatch(r"[a-zA-Z0-9.:\[\]-]{1,260}",address):
                        result["address"] = address
                    item["servers"].append(result)
                item["server_count"] = len(servers)
            items.append(item)
        return {"resource": op, "page": page, "items": items}

    def run(self, op, data):
        if self.domain:
            data = dict(data)
            if op != "status" and (data.pop("_domain", None) != self.domain or data.pop("_path", None) != self.path
                                   or op not in ("preview","apply","purge")):
                raise ValueError("Site mismatch")
        if op in ("sites", "certificates", "logs", "upstreams", "nodes", "log_report", "upstream_preview", "renewal"):
            return self.inventory(op, data)
        if op == "status":
            content = self.read()
            ttl = re.search(r"^(?:proxy|fastcgi)_cache_valid 200 ([0-9]+)m;$", content, re.M)
            return {"minutes": int(ttl.group(1)) if ttl else None, "ui": self.cfg.get("ui","").rstrip("/"), "domain": self.domain, "path": self.path, "revision": revision(content), "pending": self.backup.exists(),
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
