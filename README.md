# Advanced Port Scanner

A Python-based TCP connect scanner for authorized IPv4 networks, with a browser dashboard for port inventory, passive service greetings, scan progress, cancellation, filtering and report exports. A separate, dependency-free static demo replays synthetic network scenarios without connecting to any targets.

**Live Demo:** [Open the interactive Advanced Port Scanner demo](https://tejahk.github.io/advanced-port-scanner-/) — synthetic scenarios only; no real network scanning or backend.

## Dashboard

![Advanced Port Scanner synthetic dashboard showing completed web application scenario](docs/dashboard-desktop.png)

Actual browser capture from the completed synthetic web lab scenario. [Mobile dashboard screenshot](docs/dashboard-mobile.png).

## Key features

- Genuine TCP socket checks with open, closed, filtered and error states; port-based service labels and optional passive greeting/OS hints.
- Bounded IPv4 ranges, CIDR blocks, pinned aliases and mixed targets in an explicitly authorized scope.
- Concurrent TCP checks with atomic scan admission, cooperative cancellation and progress based on completed checks.
- Browser dashboard with host expansion, search and CSV/HTML/XML reporting.
- Interactive static demo with three synthetic scenarios, progress, replay, cancellation, text/state filtering and labeled reports.
- Local-only API with scope validation, origin/host checks and an ephemeral session token.

## Technology stack

| Layer | Technology |
| --- | --- |
| Scanner and API | Python 3.10+, sockets, HTTPServer, ipaddress, ThreadPoolExecutor, threading |
| Frontend | HTML, CSS, JavaScript |
| Public demo | Static fixture data, JavaScript state machine, Blob downloads |
| Testing | Python unittest, Node.js built-in tests, Playwright (optional browser tests) |
| Publication | GitHub Actions and GitHub Pages (static files only) |

## System architecture

```mermaid
flowchart LR
    subgraph Local["Local authorized scanner"]
        A["Browser dashboard"] <-->|"Same-origin HTTP · session token"| B["Loopback HTTP API"]
        B --> C["Scope and port validation"]
        C --> D["Scan manager · bounded thread pool"]
        D --> E["Authorized IPv4 targets"]
        D --> F["In-memory results"]
        F --> B
    end
    subgraph Public["Separate static demo"]
        G["Static HTML / CSS"] --> H["JavaScript state machine"]
        I["Predefined synthetic fixtures"] --> H
        H --> J["Progress · filter · report export"]
    end
```

No connection exists between the public demo and the local scanning API.

## TCP scanning workflow

1. Validate target and port selections against the configured scope and resource limits.
2. Admit one scan atomically and process selected ports in bounded worker batches.
3. Use a TCP connect attempt with a configured timeout; a connection succeeds (open), is refused (closed), times out/is unreachable (filtered), or reports an error.
4. For open ports, optionally read a short passive greeting; do not send protocol commands.
5. Aggregate completed checks, publish snapshots to the dashboard and export results.

A refusal indicates reachability; an unresponsive port does not establish that a host is down. Service and risk labels are port-based hints, **not confirmed vulnerabilities**.

## Concurrency and resource management

- One active scan per process; locked state snapshots and an event-based cancellation signal.
- A bounded thread pool (1–16 workers) queues only one batch at a time. Cancellation prevents new batches while outstanding checks finish.
- Limits: 32 unique hosts, 1,024 distinct ports, 2,048 total checks, 0.2–3 second connection timeout, 8 KiB request body, 120-second scan budget checked between batches.

## Security and authorized use

The real API binds to `127.0.0.1` only and defaults to a single loopback target. Authorized RFC1918 lab networks must be explicitly configured by the operator. Public IPs, arbitrary DNS, IPv6 and link-local addresses are rejected. Same-origin Host/Origin checks and a per-process token protect the local API; inputs and report output are validated or escaped. Do not forward the scanner port, expose it through tunnels or reverse proxies, or deploy the real API.

The public demo has no backend, credentials, scanning API or user-entered target. It uses documentation-only IPv4 fixtures and a restrictive Content Security Policy that denies outbound connections.

## Local installation

Clone the stabilization branch (no dependencies beyond Python):

```sh
git clone -b feature/scanner-stabilization https://github.com/Tejahk/advanced-port-scanner-.git
cd advanced-port-scanner-
```

**Windows (PowerShell)**

```powershell
python scanner.py
```

**Linux/macOS**

```sh
python3 scanner.py
```

Open the address printed by the server (default `http://127.0.0.1:9876`) if the browser does not open automatically. To check the scanner's own HTTP listener, select target `127.0.0.1`, Custom ports, and port `9876`. Stop the server with Ctrl+C. Use `--no-browser` to suppress automatic opening or `--port 9877` if the default port is occupied. For other authorized local lab targets, see `python scanner.py --help`.

## Preview the synthetic demo

Serve the isolated static directory only:

```sh
python -m http.server 8765 --bind 127.0.0.1 --directory demo
```

On Linux/macOS use `python3` if needed. Open `http://127.0.0.1:8765`. Choose a scenario, run the simulation, expand results, filter by text/state and download reports. The demo never sends TCP probes, and exported results explicitly say SIMULATED.

| Genuine local scanner | Synthetic public demo |
| --- | --- |
| Real TCP connections to authorized scope | Predefined documentation IPs only |
| Python process with loopback HTTP API | Browser-only HTML/CSS/JS |
| Actual socket outcomes | Fictional port states and latency values |
| Local result exports | Clearly labeled synthetic result exports |

## Verified testing

- 16 Python regression tests passed, including controlled loopback open/closed socket tests, concurrent admission, cancellation, validation and security checks.
- Windows startup, local browser dashboard and actual open port `127.0.0.1:9876` manually confirmed by the project owner.
- JavaScript frontend regression passed; 7 static demo tests passed covering scenarios, progress, cancellation, replay, filters, exports and network isolation.
- Desktop (1440×900) and mobile (390×844) Chromium browser checks passed: scenario selection, progress, cancellation, replay, filtering, expandable results and CSV/HTML/XML downloads. No page-level horizontal overflow or unexpected network requests. [Verified Actions run](https://github.com/Tejahk/advanced-port-scanner-/actions/runs/51067540454).

Reproduce from the repository directory:

```sh
python -m unittest discover -s tests -v
node tests/frontend.test.cjs
node --test tests/demo.test.cjs
node --check demo/app.js
node --check demo/fixtures.js
```

Optional browser tests (test-only dependencies):

```sh
python -m pip install playwright==1.66.1
python -m playwright install chromium
python tests/demo_browser.py
```

On Linux/macOS use `python3` if required. If using an installed Chromium executable, set the `DEMO_CHROME` environment variable to its path. Screenshots are captured in `browser-evidence/`. Runtime has no third-party dependencies.

## Project structure

```text
scanner.py                    Local API, validation, concurrency, TCP engine
scanner_data.py               Service mappings and passive banner heuristics
frontend.html                 Genuine local scanner dashboard
Advanced_Port_Scanner (1).py  Backward-compatible launcher
demo/                         Isolated static synthetic demo
  index.html
  styles.css
  fixtures.js
  app.js
tests/                        Backend, frontend, fixture and browser checks
.github/workflows/            Test-only CI and gated Pages publication
docs/                         Publication instructions and browser evidence
PROJECT_STATUS.md             Detailed development and verification record
```

## Known limitations

IPv4/TCP only; full-range scans are disabled. No reverse DNS, MAC collection, TLS certificate inspection, active service fingerprinting, persistent storage or multi-user isolation. OS hints are tentative. The HTTP server is not a production server; do not expose it publicly. A running batch may finish after cancellation/time budget. Synthetic data is for demonstration and is not evidence of real hosts.

See [PROJECT_STATUS.md](PROJECT_STATUS.md) for verification details and [release and publication instructions](docs/PUBLICATION.md) for the gated release process.
