"""Local-only, bounded TCP inventory for explicitly authorized IPv4 networks."""
import argparse
import errno
import ipaddress
import json
import math
import re
import secrets
import socket
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from scanner_data import SERVICE_DB, RISK_DB, parse_banner, presets

MAX_HOSTS = 32
MAX_PORTS = 1024
MAX_CHECKS = 2048
MAX_THREADS = 16
MAX_BODY = 8192
MAX_SCAN_SECONDS = 120
LOCAL_NETWORKS = tuple(map(ipaddress.IPv4Network, (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"
)))
FRONTEND = Path(__file__).with_name("frontend.html")


class Scope:
    """Immutable operator-defined scope; aliases are pinned, never DNS-resolved."""
    def __init__(self, networks=("127.0.0.1/32",), aliases=None):
        self.networks = tuple(ipaddress.IPv4Network(n, strict=True) for n in networks)
        if not self.networks or any(
            not any(n.subnet_of(allowed) for allowed in LOCAL_NETWORKS)
            for n in self.networks
        ):
            raise ValueError("Only explicit loopback or RFC1918 networks are allowed")
        self.aliases = {"localhost": "127.0.0.1"}
        for name, ip in (aliases or {}).items():
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", name):
                raise ValueError("Invalid configured hostname")
            self.aliases[name.lower()] = str(self.check(ip))

    def check(self, value):
        ip = ipaddress.IPv4Address(value)
        if not any(ip in net for net in self.networks):
            raise ValueError("Target outside configured authorized scope")
        return ip

    def resolve(self, name):
        if not isinstance(name, str) or name.lower() not in self.aliases:
            raise ValueError("Use localhost or an operator-configured hostname")
        return str(self.check(self.aliases[name.lower()]))

    def targets(self, value):
        if not isinstance(value, str) or not value.strip() or len(value) > 2048:
            raise ValueError("Target must be a nonempty string of at most 2048 characters")
        tokens = re.split(r"[,;\r\n]+", value.strip())
        if len(tokens) > MAX_HOSTS:
            raise ValueError("Too many target entries")
        result = {}
        for token in tokens:
            token = token.strip()
            if not token:
                raise ValueError("Empty target entry")
            if token.lower() in self.aliases:
                addresses = [self.resolve(token)]
            elif "/" in token:
                net = ipaddress.IPv4Network(token, strict=False)
                count = net.num_addresses - 2 if net.prefixlen < 31 else net.num_addresses
                if count > MAX_HOSTS:
                    raise ValueError("CIDR exceeds host limit")
                addresses = net.hosts()
            elif "-" in token:
                a, b = token.split("-", 1)
                start = ipaddress.IPv4Address(a)
                end = ipaddress.IPv4Address(
                    b if "." in b else a.rsplit(".", 1)[0] + "." + b
                )
                count = int(end) - int(start) + 1
                if not 1 <= count <= MAX_HOSTS:
                    raise ValueError("Invalid or oversized IP range")
                addresses = (ipaddress.IPv4Address(i) for i in range(int(start), int(end)+1))
            else:
                addresses = [ipaddress.IPv4Address(token)]
            for address in addresses:
                ip = str(self.check(address))
                result.setdefault(ip, token if token.lower() in self.aliases else ip)
                if len(result) > MAX_HOSTS:
                    raise ValueError("Too many unique hosts")
        return result


def parse_ports(spec):
    if not isinstance(spec, str) or not spec or len(spec) > 2048:
        raise ValueError("Invalid port selection")
    if spec in presets():
        return presets()[spec]
    if spec == "full":
        raise ValueError("Full scan disabled in bounded Phase 1 mode")
    ports = set()
    for part in spec.split(","):
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part.strip())
        if not match:
            raise ValueError("Invalid port or port range")
        a, b = int(match[1]), int(match[2] or match[1])
        if not 1 <= a <= b <= 65535 or b-a+1 > MAX_PORTS:
            raise ValueError("Port range outside limits")
        ports.update(range(a, b+1))
        if len(ports) > MAX_PORTS:
            raise ValueError("Too many ports")
    return sorted(ports)


def validate(data, scope):
    if not isinstance(data, dict):
        raise ValueError("JSON object required")
    targets = scope.targets(data.get("target"))
    ports = parse_ports(data.get("ports", "common"))
    timeout = data.get("timeout", 1)
    threads = data.get("threads", 8)
    os_detect = data.get("os_detect", False)
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not .2 <= timeout <= 3:
        raise ValueError("Timeout must be between 0.2 and 3 seconds")
    if type(threads) is not int or not 1 <= threads <= MAX_THREADS:
        raise ValueError("Threads must be between 1 and 16")
    if type(os_detect) is not bool:
        raise ValueError("os_detect must be boolean")
    if len(targets)*len(ports) > MAX_CHECKS:
        raise ValueError("Scan exceeds total port-check budget")
    return targets, ports, timeout, threads, os_detect


def tcp_connect_scan(ip, port, timeout):
    """Connect only; optionally read a bounded passive greeting. No protocol probes."""
    result = dict(port=port, protocol="tcp", status="error", service=SERVICE_DB.get(port, "unknown"),
                  version=None, banner=None, latency=None, risk="INFO")
    start = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            code = sock.connect_ex((ip, port))
            if code == 0:
                result.update(status="open", latency=round((time.monotonic()-start)*1000, 2),
                              risk=RISK_DB.get(port, "INFO"))
                try:
                    sock.settimeout(min(timeout, .25))
                    raw = sock.recv(256).decode("utf-8", errors="replace")
                    banner = "".join(c for c in raw if c.isprintable() or c in "\r\n\t")[:100]
                    result.update(banner=banner or None, version=parse_banner(banner, port))
                except OSError:
                    pass
            elif code in (errno.ECONNREFUSED, 10061):
                result["status"] = "closed"
            elif code in (errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH,
                          10060, 10065, 10051):
                result["status"] = "filtered"
    except ConnectionRefusedError:
        result["status"] = "closed"
    except (TimeoutError, socket.timeout):
        result["status"] = "filtered"
    except OSError:
        pass
    return result


def estimate_os(results):
    banners = " ".join(p["banner"] or "" for p in results).lower()
    if "openssh" in banners:
        return dict(os="Linux/Unix", confidence="low", method="Passive SSH greeting")
    if "windows" in banners or "microsoft" in banners:
        return dict(os="Windows", confidence="low", method="Passive greeting")
    return dict(os="Unknown", confidence="none", method="Insufficient passive evidence")


class ScanManager:
    """One scan per server. Atomic admission, cooperative cancellation, snapshots."""
    def __init__(self, probe=tcp_connect_scan):
        self.lock = threading.Lock()
        self.probe = probe
        self.cancel = threading.Event()
        self.worker = None
        self.state = "idle"
        self.results = []
        self.logs = []
        self.progress = self.total = 0
        self.current_ip = ""
        self.error = None

    def _log(self, message, level="info"):
        self.logs.append(dict(id=len(self.logs)+1, msg=message, level=level))

    def start(self, targets, ports, timeout, threads, os_detect):
        with self.lock:
            if self.state in ("running", "cancelling"):
                return False
            self.cancel = threading.Event()
            self.state = "running"
            self.results = []
            self.logs = []
            self.progress = 0
            self.total = len(targets)*len(ports)
            self.current_ip = ""
            self.error = None
            self.worker = threading.Thread(target=self._run,
                args=(targets, ports, timeout, threads, os_detect, self.cancel), daemon=True)
            self.worker.start()
            return True

    def stop(self):
        with self.lock:
            if self.state in ("running", "cancelling"):
                self.state = "cancelling"
                self.cancel.set()
                return True
            return False

    def _run(self, targets, ports, timeout, threads, os_detect, cancel):
        deadline = time.monotonic() + MAX_SCAN_SECONDS
        final = "completed"
        error = None
        try:
            with ThreadPoolExecutor(max_workers=threads) as pool:
                for ip, label in targets.items():
                    if cancel.is_set():
                        break
                    started = time.monotonic()
                    checked = []
                    with self.lock:
                        self.current_ip = ip
                        self._log(f"Checking {ip}")
                    # At most one bounded batch is queued; never enqueue the entire scan.
                    for offset in range(0, len(ports), threads):
                        if cancel.is_set():
                            break
                        if time.monotonic() >= deadline:
                            final, error = "failed", "Scan time budget exceeded"
                            break
                        batch = ports[offset:offset+threads]
                        checked.extend(pool.map(lambda p: self.probe(ip, p, timeout), batch))
                        with self.lock:
                            self.progress += len(batch)
                    if checked:
                        reachable = any(p["status"] in ("open", "closed") for p in checked)
                        host = dict(ip=ip, hostname=None, display_host=label, input_label=label,
                                    mac=None, status="up" if reachable else "unknown", latency=None,
                                    ports=checked, open_count=sum(p["status"]=="open" for p in checked),
                                    scan_time=round(time.monotonic()-started, 2),
                                    os_info=estimate_os(checked) if os_detect else None)
                        with self.lock:
                            self.results.append(host)
                            self._log(f"{ip}: {len(checked)} checked, {host['open_count']} open")
                    if final == "failed":
                        break
        except Exception:
            final, error = "failed", "Scan worker failed"
        finally:
            with self.lock:
                if cancel.is_set() and final != "failed":
                    final = "cancelled"
                self.state, self.error, self.current_ip = final, error, ""
                self._log(f"Scan {final}", "warn" if final != "completed" else "success")

    def snapshot(self):
        with self.lock:
            return dict(state=self.state, running=self.state in ("running", "cancelling"),
                        completed=self.state == "completed", progress=self.progress, total=self.total,
                        pct=min(100, int(self.progress*100/self.total)) if self.total else 0,
                        current_ip=self.current_ip, error=self.error, log=list(self.logs[-50:]),
                        hosts_found=sum(r["status"]=="up" for r in self.results),
                        open_ports=sum(r["open_count"] for r in self.results),
                        closed_ports=sum(p["status"]=="closed" for r in self.results for p in r["ports"]),
                        result_count=len(self.results))

    def get_results(self):
        with self.lock:
            return list(self.results)


class LocalServer(HTTPServer):
    def __init__(self, port=9876, scope=None, manager=None):
        self.scope = scope or Scope()
        self.manager = manager or ScanManager()
        self.token = secrets.token_hex(32)
        super().__init__(("127.0.0.1", port), Handler)
        self.authority = f"127.0.0.1:{self.server_port}"

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(2)
        return connection, address


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def respond(self, data, status=200, html=False):
        body = data.encode("utf-8") if html else json.dumps(data, allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def authorized(self, page=False):
        origin = self.headers.get("Origin")
        if (self.headers.get("Host") != self.server.authority or
                (origin is not None and origin != "http://" + self.server.authority) or
                self.headers.get("Sec-Fetch-Site") == "cross-site"):
            self.respond({"error": "Local same-origin requests only"}, 403)
            return False
        if not page and not secrets.compare_digest(self.headers.get("X-Scanner-Token", "").encode("utf-8"), self.server.token.encode("ascii")):
            self.respond({"error": "Local session token required"}, 403)
            return False
        return True

    def do_OPTIONS(self):
        self.respond({"error": "Cross-origin requests not supported"}, 403)

    def do_GET(self):
        path = urlsplit(self.path)
        page = path.path in ("/", "/index.html")
        if not self.authorized(page):
            return
        if page:
            self.respond(FRONTEND.read_text(encoding="utf-8").replace("__LOCAL_SESSION_TOKEN__", self.server.token), html=True)
        elif path.path == "/ping":
            self.respond({"ok": True, "version": "1.1", "mode": "local-only"})
        elif path.path == "/status":
            self.respond(self.server.manager.snapshot())
        elif path.path == "/results":
            self.respond({"results": self.server.manager.get_results()})
        elif path.path == "/resolve":
            try:
                host = parse_qs(path.query, max_num_fields=2).get("host", [""])[0]
                ip = self.server.scope.resolve(host)
                self.respond({"host": host, "ips": [ip]})
            except ValueError:
                self.respond({"error": "Unknown or unauthorized configured hostname"}, 400)
        elif path.path == "/stop":
            self.respond({"error": "Use POST"}, 405)
        else:
            self.respond({"error": "Not found"}, 404)

    def do_POST(self):
        if not self.authorized():
            return
        if self.path == "/stop":
            accepted = self.server.manager.stop()
            self.respond({"ok": accepted}, 200 if accepted else 409)
            return
        if self.path != "/scan":
            self.respond({"error": "Not found"}, 404)
            return
        if (self.headers.get_content_type() != "application/json" or self.headers.get("Transfer-Encoding")
                or len(self.headers.get_all("Content-Length", [])) != 1):
            self.respond({"error": "JSON with Content-Length required"}, 415)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                raise ValueError("Body required")
            if length > MAX_BODY:
                self.respond({"error": "Request too large"}, 413)
                return
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete body")
            data = json.loads(raw)
            args = validate(data, self.server.scope)
        except (ValueError, UnicodeError, OSError, RecursionError):
            self.respond({"error": "Invalid request or target outside allowed limits"}, 400)
            return
        if not self.server.manager.start(*args):
            self.respond({"error": "Scan already in progress"}, 409)
            return
        self.respond({"ok": True, "targets": len(args[0]), "ports": len(args[1])}, 202)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9876)
    parser.add_argument("--allow-network", action="append", default=[])
    parser.add_argument("--alias", action="append", default=[], metavar="NAME=IP")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    try:
        scope = Scope(["127.0.0.1/32", *args.allow_network], dict(a.split("=", 1) for a in args.alias))
        server = LocalServer(args.port, scope)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    with server:
        url = "http://" + server.authority
        print(f"Local scanner: {url} (authorized targets only)")
        if not args.no_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.manager.stop()
            if server.manager.worker:
                server.manager.worker.join()


if __name__ == "__main__":
    main()
