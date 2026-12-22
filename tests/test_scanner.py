import http.client
import json
import socket
import threading
import time
import unittest
from unittest.mock import patch, MagicMock

from scanner import LocalServer, ScanManager, Scope, parse_ports, validate, tcp_connect_scan


class ValidationTests(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(parse_ports("65535,1-3,2"), [1, 2, 3, 65535])
        self.assertTrue(parse_ports("common"))
        self.assertTrue(parse_ports("top100"))

    def test_bad_ports(self):
        for spec in ["0", "65536", "9-2", "-1", "1-65535", "1,,2", "full", "1.5", None, True]:
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                parse_ports(spec)

    def test_ip_formats_and_alias(self):
        scope = Scope(["192.168.1.0/24"], {"lab": "192.168.1.2"})
        self.assertEqual(list(scope.targets("lab;192.168.1.2-4")), ["192.168.1.2", "192.168.1.3", "192.168.1.4"])
        self.assertEqual(len(scope.targets("192.168.1.0/30")), 2)
        self.assertEqual(len(scope.targets("192.168.1.0/31")), 2)

    def test_reject_entire_invalid_selection(self):
        for target in ["127.0.0.1,8.8.8.8", "127.0.0.1-999", "127.0.0.4-1", "0.0.0.0/0",
                       "127.0.0.1/8", "::1", "127.0.0.1,garbage", "169.254.169.254", "example.com"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                Scope().targets(target)

    def test_scope_rejects_public_and_link_local(self):
        for network in ["0.0.0.0/0", "8.8.8.8/32", "169.254.0.0/16", "::1/128"]:
            with self.subTest(network=network), self.assertRaises(ValueError):
                Scope([network])

    def test_invalid_request_types(self):
        for extra in [{"timeout": float("nan")}, {"timeout": float("inf")}, {"timeout": True},
                      {"threads": 17}, {"threads": 0}, {"threads": 1.5}, {"os_detect": "false"},
                      {"target": []}, {"ports": []}]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                validate({"target": "localhost", **extra}, Scope())

    def test_total_budget(self):
        with self.assertRaises(ValueError):
            validate({"target": "192.168.1.1-4", "ports": "1-1024"}, Scope(["192.168.1.0/24"]))


class ManagerTests(unittest.TestCase):
    def test_atomic_admission_and_cancel_partial(self):
        entered, release = threading.Event(), threading.Event()
        def probe(ip, port, timeout):
            entered.set()
            if not release.wait(2):
                raise RuntimeError("test synchronization failure")
            return {"port": port, "status": "closed"}
        manager = ScanManager(probe)
        try:
            self.assertTrue(manager.start({"127.0.0.1": "local"}, list(range(1, 9)), .2, 1, False))
            self.assertTrue(entered.wait(1))
            outcomes = []
            callers = [threading.Thread(target=lambda: outcomes.append(
                manager.start({"127.0.0.1": "local"}, [1], .2, 1, False))) for _ in range(8)]
            for t in callers: t.start()
            for t in callers: t.join()
            self.assertEqual(outcomes, [False]*8)
            self.assertTrue(manager.stop())
            self.assertEqual(manager.snapshot()["state"], "cancelling")
        finally:
            release.set()
            if manager.worker: manager.worker.join(3)
        status = manager.snapshot()
        self.assertEqual(status["state"], "cancelled")
        self.assertFalse(status["completed"])
        self.assertEqual(status["progress"], 1)
        self.assertLess(status["pct"], 100)
        self.assertEqual(len(manager.get_results()[0]["ports"]), 1)
        self.assertTrue(manager.start({"127.0.0.1": "local"}, [1], .2, 1, False))
        manager.worker.join(3)
        self.assertEqual(manager.snapshot()["state"], "completed")

    def test_worker_failure(self):
        def fail(*_): raise RuntimeError("test exception")
        manager = ScanManager(fail)
        manager.start({"127.0.0.1": "local"}, [1], .2, 1, False)
        manager.worker.join(2)
        self.assertEqual(manager.snapshot()["state"], "failed")
        self.assertFalse(manager.snapshot()["completed"])

    def test_windows_socket_codes(self):
        for code, state in [(10061, "closed"), (10060, "filtered"), (10065, "filtered"), (10013, "error")]:
            with self.subTest(code=code), patch("scanner.socket.socket") as factory:
                sock = factory.return_value.__enter__.return_value
                sock.connect_ex.return_value = code
                self.assertEqual(tcp_connect_scan("127.0.0.1", 1, .2)["status"], state)
                factory.return_value.__exit__.assert_called_once()


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.server = LocalServer(0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.manager.stop()
        if self.server.manager.worker: self.server.manager.worker.join(4)
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def request(self, method, path, data=None, headers=None, token=True):
        h = {"X-Scanner-Token": self.server.token} if token else {}
        if data is not None: h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request(method, path, json.dumps(data) if data is not None else None, h)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally: conn.close()

    def test_frontend_and_session(self):
        status, headers, body = self.request("GET", "/", token=False)
        self.assertEqual(status, 200)
        self.assertIn(self.server.token.encode(), body)
        self.assertNotIn(b"__LOCAL_SESSION_TOKEN__", body)
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(self.request("GET", "/ping")[0], 200)
        self.assertEqual(self.request("GET", "/status", token=False)[0], 403)

    def test_cors_host_and_mutating_get(self):
        for headers in [{"Origin": "https://example.com"}, {"Host": "example.com"}, {"Sec-Fetch-Site": "cross-site"}]:
            status, returned, _ = self.request("GET", "/", headers=headers)
            self.assertEqual(status, 403)
            self.assertNotIn("Access-Control-Allow-Origin", returned)
        self.assertEqual(self.request("OPTIONS", "/scan")[0], 403)
        self.assertEqual(self.request("GET", "/stop")[0], 405)

    def test_invalid_and_oversized_requests(self):
        self.assertEqual(self.request("POST", "/scan", {"target": "8.8.8.8"})[0], 400)
        self.assertEqual(self.request("POST", "/scan", {"target": "localhost", "ports": "0"})[0], 400)
        self.assertEqual(self.request("POST", "/scan", {"target": "x"*9000})[0], 413)
        self.assertEqual(self.request("POST", "/scan", {"target": "localhost"}, token=False)[0], 403)
        self.assertEqual(self.server.manager.snapshot()["state"], "idle")

    def test_api_cancel_and_conflict(self):
        entered, release = threading.Event(), threading.Event()
        def probe(ip, port, timeout):
            entered.set()
            release.wait(2)
            return {"port": port, "status": "closed"}
        self.server.manager.probe = probe
        data = {"target": "localhost", "ports": "1-4", "threads": 1}
        try:
            self.assertEqual(self.request("POST", "/scan", data)[0], 202)
            self.assertTrue(entered.wait(1))
            self.assertEqual(self.request("POST", "/scan", data)[0], 409)
            self.assertEqual(self.request("POST", "/stop")[0], 200)
            self.assertEqual(json.loads(self.request("GET", "/status")[2])["state"], "cancelling")
        finally:
            release.set()
            if self.server.manager.worker:
                self.server.manager.worker.join(3)
        status = json.loads(self.request("GET", "/status")[2])
        self.assertEqual(status["state"], "cancelled")
        self.assertEqual(status["progress"], 1)
        self.assertEqual(self.request("POST", "/stop")[0], 409)

    def test_resolve_only_pinned_alias(self):
        self.assertEqual(self.request("GET", "/resolve?host=localhost")[0], 200)
        self.assertEqual(self.request("GET", "/resolve?host=example.com")[0], 400)

    def test_real_controlled_open_closed_and_banner(self):
        # Exactly two owned ephemeral loopback sockets. One listens; one does not.
        with socket.socket() as listener, socket.socket() as closed:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)
            closed.bind(("127.0.0.1", 0))
            def greet():
                conn, _ = listener.accept()
                with conn: conn.sendall(b'SSH-2.0-LabFixture <script>test</script>\r\n')
            fixture = threading.Thread(target=greet, daemon=True)
            fixture.start()
            ports = f"{listener.getsockname()[1]},{closed.getsockname()[1]}"
            self.assertEqual(self.request("POST", "/scan", {"target": "localhost", "ports": ports})[0], 202)
            self.server.manager.worker.join(4)
            fixture.join(4)
            status = json.loads(self.request("GET", "/status")[2])
            results = json.loads(self.request("GET", "/results")[2])["results"]
            self.assertEqual(status["state"], "completed")
            self.assertEqual(status["pct"], 100)
            self.assertEqual(status["open_ports"], 1)
            self.assertEqual(status["closed_ports"], 1)
            self.assertEqual({p["status"] for p in results[0]["ports"]}, {"open", "closed"})
            self.assertIn("<script>", next(p["banner"] for p in results[0]["ports"] if p["status"]=="open"))


if __name__ == "__main__": unittest.main()
