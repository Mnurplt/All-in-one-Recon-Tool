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

Python 3.9 or newer is required.

### Global command (available from any directory)

For a command that works without activating a project virtual environment, install with `pipx`. Install `pipx` if needed:

On Windows PowerShell:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
```

On Ubuntu, install `pipx` with the system package manager; on macOS, use Homebrew:

```bash
sudo apt install pipx       # Ubuntu
brew install pipx           # macOS
pipx ensurepath
```

Open a new terminal after `ensurepath`, then install Wired Recon directly from the repository:

```text
pipx install git+https://github.com/Mnurplt/Wired-Recon.git
```

The `wired-recon` command is then available from any working directory. Upgrade it with `pipx upgrade wired-recon`.

### Install from a local checkout

For development, install runtime dependencies in a project virtual environment from the repository root:

Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

In Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
```

On Linux, `python3` is provided by the operating system. A system-level `python` alias (for example, the distro's `python-is-python3` package) is optional and is not a project dependency; after activating the virtual environment, use its `python` command as shown above.
When using this virtual environment, activate it in each terminal session; `wired-recon` can then be called from any current working directory. For development and tests, also install `requirements-dev.txt`.

## Uninstall

If installed globally with `pipx`, run this from any directory:

```bash
pipx uninstall wired-recon
```

If installed in the project's virtual environment, remove it from the repository root:

On Linux or macOS:

```bash
.venv/bin/python -m pip uninstall wired-recon
```

In Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip uninstall wired-recon
```

This removes the installed package and its `wired-recon` command, but leaves the source checkout and virtual environment in place. To remove the dedicated virtual environment and its dependencies as well, delete the `.venv` directory after uninstalling.

If you separately installed the optional Windows global launcher, also delete `%LOCALAPPDATA%\WiredRecon\bin\wired-recon.cmd` and remove `%LOCALAPPDATA%\WiredRecon\bin` from your user `PATH`. The `pip uninstall` command does not remove that launcher.

## CLI

```text
wired-recon --help
wired-recon --man
wired-recon --version
```

Run `wired-recon` without arguments to see the startup banner and enter a target interactively. The default action is the `top20` TCP port check. You can also pass a target directly. Add `--no-banner` to skip the startup animation and banner for one run:

```bash
wired-recon -t <authorized-target> --ports 80,443 --no-banner
```

The full-screen 0/1 animation runs once on the first interactive launch in each terminal session. Further runs from that same terminal show the static banner; opening a new terminal session plays the animation again. `--no-banner` skips both the animation and banner for one run.

Use a target that you are authorized to assess:

```bash
wired-recon -t <authorized-target> --ports 80,443
wired-recon -t <authorized-target> --subdomains
wired-recon -t <authorized-target> --dirs
wired-recon -t <authorized-target> --vhosts
wired-recon -t <authorized-target> --all --concurrency 100
```

`--ports` accepts `top20`, `top100`, comma-separated ports, and inclusive ranges (for example `80,443` or `8000-8100`). Ports must be in the TCP range 1–65535. Concurrency must be at least 1; values above 1000 are capped with a warning.

HTTP scanning and wordlist options:

- `--insecure`: allow self-signed or unverified TLS certificates in HTTP scans.
- `--delay <seconds>`: add a delay between HTTP requests (default `0.0`).
- `--retries <count>`: set retry attempts for transient HTTP errors (default `1`).
- `--subdomains-wordlist <path>`, `--dirs-wordlist <path>`, `--vhosts-wordlist <path>`: override the wordlist per scan module (falling back to `--wordlist` or the built-in wordlists).

Pass `-o`/`--output` to save results. JSON is the default; `.html`, `.md`, and `.markdown` extensions select HTML or Markdown automatically. `--format json|html|markdown` can select a format explicitly. The exporters only format the scan results already held by the program; they do not initiate network activity.

## Tests

Run the local, offline tests with:

```bash
python -m pytest
```

They cover port-specification parsing, CLI help/version/manual behavior, target argument validation, the scan modules (port, subdomain, directory, and virtual-host scanners), and report rendering. The tests do not perform live scans or send network traffic.

## Repository layout

```text
core/       Configuration, logging, help text, and report renderers
modules/    Port, subdomain, directory, and virtual-host scan modules
wordlists/  Built-in directory, subdomain, and virtual-host candidates (common_dirs.txt, common_subdomains.txt, common_vhosts.txt)
tests/      Offline parser, CLI, scan module, and report tests
recon.py    CLI entry point and scan orchestration
```
