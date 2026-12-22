# Advanced Port Scanner

Local TCP inventory and reporting tool for networks you own or have explicit authorization to inspect. Phase 1 stabilizes the original Python/HTML implementation without a visual redesign.

**This is not a public scanning service.** The HTTP server always binds to 127.0.0.1. Do not forward its port, expose it through a tunnel or reverse proxy, or deploy this live scan API. A future portfolio demo should use isolated fixtures or prerecorded synthetic results.

## Run locally (Windows, macOS, Linux)

Requires Python 3.10+; there are no third-party runtime dependencies.

```text
python scanner.py
```

Open the reported http://127.0.0.1:9876 address if the browser does not open automatically. Use `--no-browser` to suppress automatic opening, or `--port 9877` if the default port is busy. The legacy script `python "Advanced_Port_Scanner (1).py"` still launches the app.

Default target scope is 127.0.0.1 only. To inspect a separately authorized private lab, explicitly configure the scope at startup using `--allow-network <authorized-RFC1918-CIDR>`. To use a pinned lab hostname, add `--alias <name=authorized-IP>`. These are operator settings, not request parameters. No public IP scope, arbitrary DNS, IPv6, or link-local targets are supported. Do not configure networks you do not own or have permission to inspect.

## Features and limits

- Single IPv4 address, bounded full/short range, CIDR, pinned aliases, and mixed targets.
- Common and extended port presets; custom TCP ports/ranges between 1 and 65535.
- Open/closed/filtered/error results, passive greeting (if sent), service name inferred by port, tentative OS hint, filtering and CSV/HTML/XML exports.
- No extra discovery probes: only selected ports are contacted. A refusal demonstrates reachability; no response does not prove a host is down.
- No MAC collection, reverse DNS, active protocol probes, TLS certificate inspection, or definitive OS identification in this checkpoint; these were deliberately removed/deferred to keep local verification bounded and avoid unexpected network activity.
- Full-range preset is disabled. Limits: 32 unique hosts, 1024 distinct ports, 2048 total checks, 1–16 workers, 0.2–3 second connection timeout, 8 KiB JSON body, 120-second scan budget checked between batches. One in-flight scan per process; cancellation stops new batches but lets the current bounded batch finish.
- Results live only in process memory. Restart clears them. A second local tab shares the process session and may see/control the same scan. Not designed for multi-user hosting.

## Architecture and local API

`scanner.py`: validation, scope management, TCP engine, scan lifecycle, local HTTP server.
`scanner_data.py`: existing service labels, risk hints, presets and passive banner parsing. Risk labels are informational port-based hints, not vulnerability findings.
`frontend.html`: existing layout, same-origin fetches, escaped rendering and exports.
`tests/`: regression suite and optional browser smoke.

API routes: GET /, /ping, /status, /results, /resolve; POST /scan and /stop. API calls require the ephemeral local session token injected into the served page. Host and Origin checks reject foreign origins; no permissive CORS. The local server limits body size and has a socket idle timeout. This is not a production HTTP server or a multi-user authentication system.

## Tests

From the repository directory:

```sh
python -m unittest discover -s tests -v
node tests/frontend.test.cjs
python -m py_compile scanner.py scanner_data.py "Advanced_Port_Scanner (1).py"
```

The Node regression test evaluates the embedded frontend JavaScript, checking rendering, export escaping and terminal status messages. Python tests create controlled ephemeral loopback listeners or mock sockets; no external host is scanned. Optional browser smoke requires locally installed Playwright and Chromium (not runtime dependencies). On PowerShell: set `$env:PYTHONPATH = "."` and `$env:CHROMIUM_PATH` to your browser executable, then run `python tests/browser_smoke.py`. Browser verification is pending, see PROJECT_STATUS.md.

## Rollback and checkpoint

Original main: `1da819dbf2abe9683fc466b4e5ed77ae63cdd858`. Phase 1 changes belong only to `feature/scanner-stabilization`.

To inspect the untouched original without overwriting your work: `git switch main`. To return to the stabilized version: `git switch feature/scanner-stabilization`. Commit or stash local work before switching. Never hard-reset a branch with uncommitted work.

The delivered Git bundle contains the original main, rollback tag `phase1-original`, and stabilization branch. Verify and clone it in a new folder:

```sh
git clone -b feature/scanner-stabilization advanced-port-scanner-phase1.bundle scanner-phase1
cd scanner-phase1
git fsck --full
git log -1 --oneline
git show phase1-original --stat
python -m unittest discover -s tests -v
node tests/frontend.test.cjs
```

Do not merge, publish a live API, or proceed to Phase 2 until reviewed.
