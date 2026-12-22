"""Real Chromium demo checks and screenshot capture; no external sites or scan API."""
import functools
import http.server
import os
from pathlib import Path
import tempfile
import threading
import xml.etree.ElementTree as ET
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(os.environ.get("SCREENSHOT_DIR", ROOT / "browser-evidence"))
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_): pass

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    handler = functools.partial(Quiet, directory=str(ROOT / "demo"))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}/"
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(executable_path=os.environ.get("DEMO_CHROME"))
                for size, file in [({"width":1440,"height":900},"dashboard-desktop.png"),({"width":390,"height":844},"dashboard-mobile.png")]:
                    context = browser.new_context(viewport=size, accept_downloads=True, device_scale_factor=1)
                    page = context.new_page()
                    errors, unexpected = [], []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    def route_request(route):
                        if route.request.url in {url,*(url+x for x in ["styles.css","fixtures.js","app.js","favicon.ico"])}:
                            route.continue_()
                        else:
                            unexpected.append(route.request.url);route.abort()
                    page.route("**/*", route_request)
                    page.goto(url)
                    assert page.get_by_text("SIMULATED DEMO").is_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.get_by_role("button",name="Run simulation").click()
                    page.wait_for_function("Number(document.querySelector('#progress').getAttribute('aria-valuenow')) > 0")
                    page.get_by_role("button",name="Stop",exact=True).click()
                    assert page.locator("#sTxt").inner_text()=="CANCELLED"
                    pct=page.locator("#pp").inner_text()
                    page.wait_for_timeout(550)
                    assert page.locator("#pp").inner_text()==pct and pct!="100%"
                    page.locator("#scenario").select_option("office")
                    assert page.locator("#pp").inner_text()=="0%"
                    page.locator("#scenario").select_option("restricted")
                    assert page.locator("#scopeHosts").inner_text()=="1"
                    page.locator("#scenario").select_option("web")
                    page.get_by_role("button",name="Run simulation").click()
                    page.wait_for_function("document.querySelector('#sTxt').textContent === 'COMPLETED'")
                    assert page.locator("#pp").inner_text()=="100%"
                    assert page.locator("#sO").inner_text()=="3"
                    assert page.locator("#sC").inner_text()=="3"
                    assert page.locator("#sF").inner_text()=="2"
                    page.locator("#statusFilter").select_option("open")
                    assert page.locator("#rCount").inner_text()=="3"
                    page.locator("#srch").fill("5432")
                    assert page.locator("#rCount").inner_text()=="1"
                    page.locator("#srch").fill("does-not-exist")
                    assert page.get_by_text("No results match these filters.").is_visible()
                    page.locator("#srch").fill("")
                    page.locator("#statusFilter").select_option("all")
                    assert page.locator("#rCount").inner_text()=="8"
                    for button in page.locator(".hrow-hdr").all():
                        button.click()
                    assert page.locator(".dpnl.show").count()==2
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    with tempfile.TemporaryDirectory() as tmp:
                        for fmt in ["csv","html","xml"]:
                            with page.expect_download() as event:
                                page.locator(f'[data-format="{fmt}"]').click()
                            target=Path(tmp)/f"report.{fmt}";event.value.save_as(target)
                            content=target.read_text()
                            assert "SIMULATED" in content and "PostgreSQL" in content
                            if fmt=="xml": assert len(ET.parse(target).getroot().findall("check"))==8
                    page.evaluate("window.scrollTo(0,0)")
                    page.screenshot(path=str(OUT/file),full_page=True,animations="disabled")
                    assert not errors,errors
                    assert not unexpected,unexpected
                    print(f"PASS {size['width']}x{size['height']}: progress, cancellation, replay, scenario selector, filters, expansion, CSV/HTML/XML downloads, no horizontal overflow or unexpected requests; captured {file}",flush=True)
                    context.close()
                browser.close()
        finally:
            server.shutdown(); thread.join()

if __name__=="__main__":main()
