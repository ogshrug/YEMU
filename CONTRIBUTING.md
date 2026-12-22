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

Run these before you open a pull request. CI runs them too, on Ubuntu and Windows.

```bash
ruff check yemu tests
ruff format --check yemu tests
mypy --platform linux && mypy --platform win32   # CI type-checks for both
pytest -q            # GUI tests run off-screen; set QT_QPA_PLATFORM=offscreen if you have no display
PYTHONPATH=. python scripts/benchmark.py [--rules DIR]   # timings for rule loading, a mock analysis and a large report
```

## Guidelines

### Keep the host safe

Anything that comes back from a guest is hostile. Quote every guest path with `shlex.quote`, and never put text from the guest into a host command or HTML. Read the [threat model](docs/threat-model.md) before you change the orchestrator, the backends or the rule sync.

### Make it work on Windows and Linux

Use `yemu.paths` for every file location, never relative paths or `/tmp` on the host. Open text files with `encoding="utf-8"`. Everything outside `yemu/gui` has to import without PySide6.

### Guest downloads

Everything that goes into a guest has a fixed SHA-256:

| What | Where |
|---|---|
| Tools | `VMProvisioner.PINNED` |
| Windows ISOs | `VMProvisioner.WINDOWS_ISOS`, newest first. The first one is the default |
| Windows software presets | `VMProvisioner.WINDOWS_PRESETS`. Open source only, from a URL with the version in it. Check the hash against the publisher's own list or signature |

`scripts/check_guest_pins.py` checks them every week.

### Guest scripts

The scripts in `yemu/guest` (`*.ps1`, `*.sh`, `trace.bt`) run inside the VM, so CI can't run them. Check that a PowerShell script still parses (`[System.Management.Automation.Language.Parser]::ParseFile`) and try your change on a real VM. What a script writes back is hostile too.

### Other code

- **Database:** add a new entry to `MIGRATIONS` in `yemu/storage/db.py`. Never edit one that was released.
- **Hypervisors:** subclass `yemu.core.vm_backend.VMBackend` and add it to `create_backend`. `tests/test_platform.py` checks that nothing is missing.
- **Events:** publish findings with `await self.bus.publish(run.analysis_id, rows)` (`yemu/core/events.py`). If you call `db.add_events` yourself, the live views miss them. A subscriber is a normal or async function that takes a list of `Event`s, passed with `Orchestrator(..., subscribers=[...])`.
- **Progress stages:** the app matches the start of the orchestrator's messages (`yemu/gui/pages/analyze.py`). If you change a message, change the list there too.

## Building releases

```bash
python scripts/build.py              # wheel, sdist and a PyInstaller bundle, with smoke tests
python scripts/build.py --installer  # Windows: also the Inno Setup installer
```

The build only installs the versions and hashes in `packaging/build-requirements.txt` (and `build-requirements-libvirt.txt` on Linux). It also writes a CycloneDX SBOM, `YEMU-<version>-<platform>.cdx.json`.

If you change the dependencies in `pyproject.toml` or `packaging/*.in`, make the lock files again with the `uv pip compile` commands at the top of `packaging/build-requirements.in`. Dependabot suggests updates every week.

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`. It builds on Windows and Ubuntu 22.04, tests the Linux bundle with a real libvirt VM, and publishes the release with the bundles, SBOMs and signed checksums.
