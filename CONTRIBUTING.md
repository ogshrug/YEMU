# Contributing to YEMU

## Development setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     Linux: source .venv/bin/activate
pip install -e ".[gui,dev]" ruff mypy
yemu doctor
```

On Linux with libvirt, create the venv with `--system-site-packages` and install `.[linux,gui,dev]`.

## Checks

Run these before opening a PR. CI runs the same checks on Ubuntu and Windows.

```bash
ruff check yemu tests
ruff format --check yemu tests
mypy --platform linux && mypy --platform win32   # CI type-checks for both
pytest -q            # GUI tests run off-screen; set QT_QPA_PLATFORM=offscreen if you have no display
PYTHONPATH=. python scripts/benchmark.py [--rules DIR]   # timings for rule loading, a mock analysis and a large report
```

## Guidelines

- **Keep the host safe.**
  - Treat anything that comes back from a guest as hostile.
  - `shlex.quote` every guest path.
  - Never interpolate guest-supplied strings into host commands or HTML.
  - Read [docs/threat-model.md](docs/threat-model.md) before touching the orchestrator, the backends or rule sync.
- **Cross-platform.**
  - Use `yemu.paths` for every file location. Never use relative paths or `/tmp` on the host.
  - Open text files with `encoding="utf-8"`.
  - Everything outside `yemu/gui` must import without PySide6.
- **Guest downloads:** everything that goes into a guest is pinned by SHA-256: tools in `VMProvisioner.PINNED`, Windows ISOs in `VMProvisioner.WINDOWS_ISOS` (newest first; the first is the default), Windows software presets in `VMProvisioner.WINDOWS_PRESETS` (open source only, from a versioned URL that doesn't move; check the hash against the publisher's own list or signature). `scripts/check_guest_pins.py` checks them weekly.
- **Database changes:** append a new entry to `MIGRATIONS` in `yemu/storage/db.py`. Never edit a released migration.
- **New hypervisors:** subclass `yemu.core.vm_backend.VMBackend` and register the backend in `create_backend`. `tests/test_platform.py` checks that the interface is complete.
- **Events:** the orchestrator publishes findings with `await self.bus.publish(run.analysis_id, rows)` (`yemu/core/events.py`), never with `db.add_events` directly, so live views see them too. A subscriber is a plain or async function that takes a list of `Event`s; pass extra ones with `Orchestrator(..., subscribers=[...])`.
- **Guest scripts** (`yemu/guest/*.ps1`, `*.sh`, `trace.bt`) run inside the guest and are injected as-is, so CI can't run them. Check that a PowerShell script still parses (`[System.Management.Automation.Language.Parser]::ParseFile`), and try the change on a real VM. Anything a guest script writes back is hostile input on the host.
- **GUI progress stages:** these match orchestrator messages by prefix (`yemu/gui/pages/analyze.py`). If you change a message, update the stage list too.

## Building releases

```bash
python scripts/build.py              # wheel, sdist and a PyInstaller bundle, with smoke tests
python scripts/build.py --installer  # Windows: also the Inno Setup installer
```

The build installs every dependency and build tool at the version and hash locked in `packaging/build-requirements.txt` (and `build-requirements-libvirt.txt` on Linux), and writes a CycloneDX SBOM of that environment next to the bundle (`YEMU-<version>-<platform>.cdx.json`). After changing dependencies in `pyproject.toml` or `packaging/*.in`, regenerate the locks with the `uv pip compile` commands at the top of `packaging/build-requirements.in`. Dependabot proposes weekly updates for them and for the GitHub Actions.

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which builds on Windows and Ubuntu 22.04, checks the Linux bundle against a real libvirt VM, and publishes a GitHub release with the bundles, the SBOMs and signed SHA-256 checksums.
