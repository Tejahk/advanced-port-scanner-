"""Optional browser smoke test. Requires Playwright and local Chromium, not runtime dependencies."""
import os
import socket
import threading
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from playwright.sync_api import sync_playwright
from scanner import LocalServer

def main():
    server = LocalServer(0)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    with socket.socket() as listener, socket.socket() as closed:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        closed.bind(("127.0.0.1", 0))
        def greet():
            conn, _ = listener.accept()
            with conn:
                conn.sendall(b'SSH-2.0-LabFixture <img src=x onerror=alert(1)>\r\n')
        fixture = threading.Thread(target=greet, daemon=True)
        fixture.start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH", "/usr/bin/chromium"), args=["--no-sandbox"])
                page = browser.new_page(accept_downloads=True)
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("dialog", lambda dialog: (errors.append("Unexpected dialog"), dialog.dismiss()))
                origin = "http://" + server.authority
                page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
                page.goto(origin)
                page.wait_for_function("!document.getElementById('bscan').disabled")
                page.locator("#st-custom").click()
                page.locator("#cp").fill(f"{listener.getsockname()[1]},{closed.getsockname()[1]}")
                page.locator("#bscan").click()
                page.wait_for_function("document.getElementById('pd').textContent === 'Scan complete.'")
                assert page.locator("#sO").inner_text() == "1"
                assert page.locator("#sC").inner_text() == "1"
                assert page.locator("#pp").inner_text() == "100%"
                assert page.locator("#tbody img").count() == 0
                assert page.locator("#tbody").get_by_text("SSH-2.0-LabFixture", exact=False).count() > 0
                with tempfile.TemporaryDirectory() as tmp:
                    for ident, extension in [("ecsv", "csv"), ("ehtm", "html"), ("exml", "xml")]:
                        with page.expect_download() as info:
                            page.locator("#"+ident).click()
                        path = Path(tmp) / ("result."+extension)
                        info.value.save_as(path)
                        content = path.read_text()
                        assert "LabFixture" in content
                        if extension == "html":
                            assert "<img src=x" not in content
                            assert "&lt;img" in content
                        elif extension == "xml":
                            ET.parse(path)
                assert not errors, errors
                browser.close()
            fixture.join(2)
        finally:
            server.manager.stop()
            if server.manager.worker:
                server.manager.worker.join(4)
            server.shutdown()
            server.server_close()
            worker.join(2)
    print("Browser smoke passed: local API, open/closed states, completion, injected banner, CSV/HTML/XML exports")

if __name__ == "__main__":
    main()
