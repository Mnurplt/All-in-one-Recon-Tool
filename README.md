# WIRED RECON

### ワイヤード・リコン

[![Tests](https://github.com/Mnurplt/Wired-Recon/actions/workflows/tests.yml/badge.svg)](https://github.com/Mnurplt/Wired-Recon/actions/workflows/tests.yml)

Wired Recon is a Python command-line tool for authorized network reconnaissance. It runs asynchronous TCP port checks and selected web/DNS modules. Scans make network requests; use them only on systems you own or are explicitly authorized to assess.

## Features

- **TCP ports:** connect checks and best-effort service/banner identification.
- **Subdomains:** DNS wordlist resolution with wildcard filtering and passive Certificate Transparency lookups through crt.sh when subdomain mode runs.
- **Directories:** HTTP requests for wordlist paths and configured file extensions.
- **Virtual hosts:** HTTP `Host` header requests compared with a baseline response.
- **Concurrency and timeout controls:** asynchronous semaphores and configurable request timeouts.
- **Reports:** JSON, HTML, and Markdown output from results already collected by the selected scans. HTML and Markdown are rendered locally and make no additional network requests.

The directory and virtual-host modules are active HTTP scans. `--all` runs all four scan modules. With no scan mode selected, the CLI runs the default `top20` TCP port check.

## Requirements and installation

Python 3.9 or newer is required. Install runtime dependencies in a virtual environment:

From the repository root on Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

In Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On Linux, `python3` is provided by the operating system. A system-level `python` alias (for example, the distro's `python-is-python3` package) is optional and is not a project dependency; after activating the virtual environment, use its `python` command as shown above.
For development and tests, also install `requirements-dev.txt`.

## CLI

```text
python recon.py --help
python recon.py --man
python recon.py --version
```

Add `--no-banner` to skip the startup animation and banner for a run:

```bash
python recon.py -t <authorized-target> --ports 80,443 --no-banner
```

The full-screen 0/1 animation runs only on the first interactive scan for your user account; subsequent runs show the static banner. Remove `~/.wired-recon/first-scan-animation-seen` to play it again.

Use a target that you are authorized to assess:

```bash
python recon.py -t <authorized-target> --ports 80,443
python recon.py -t <authorized-target> --subdomains
python recon.py -t <authorized-target> --dirs
python recon.py -t <authorized-target> --vhosts
python recon.py -t <authorized-target> --all --concurrency 100
```

`--ports` accepts `top20`, `top100`, comma-separated ports, and inclusive ranges (for example `80,443` or `8000-8100`). Ports must be in the TCP range 1–65535. Concurrency must be at least 1; values above 1000 are capped with a warning.

Pass `-o`/`--output` to save results. JSON is the default; `.html`, `.md`, and `.markdown` extensions select HTML or Markdown automatically. `--format json|html|markdown` can select a format explicitly. The exporters only format the scan results already held by the program; they do not initiate network activity.

## Tests

Run the local, offline tests with:

```bash
python -m pytest
```

They cover port-specification parsing, CLI help/version/manual behavior, target argument validation, and report rendering. The tests do not perform scans or send network traffic.

## Repository layout

```text
core/       Configuration, logging, help text, and report renderers
modules/    Port, subdomain, directory, and virtual-host scan modules
wordlists/  Built-in subdomain and virtual-host candidates
tests/      Offline parser, CLI, and report tests
recon.py    CLI entry point and scan orchestration
```
