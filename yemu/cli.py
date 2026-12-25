"""
Headless entry point; works on Linux and Windows.

    yemu vm create ubuntu-clean            # build an isolated analysis VM (qemu or libvirt)
    yemu analyze sample.bin                # detonate a sample
    yemu analyze sample.bin --backend mock --json
    yemu reports / yemu report 3
    yemu sync-rules
    yemu doctor
"""

import argparse
import asyncio
import copy
import json
import logging
import os
import platform
import sys
from pathlib import Path

from yemu import __version__, paths
from yemu import config as yemu_config
from yemu.core import archives, lived_in, online, programs, terminal
from yemu.core.internet import EXITS
from yemu.core.report_model import hop_text
from yemu.core.vm_backend import BACKENDS, create_backend
from yemu.core.vm_catalog import CATALOG
from yemu.core.vm_provisioner import VMProvisioner

SEVERITY_PREFIX = {"INFO": "[*]", "WARN": "[!]", "CRITICAL": "[X]"}

logger = logging.getLogger(__name__)


def _printer(quiet=False):
    def ui_callback(msg, severity="INFO"):
        if quiet and severity == "INFO":
            return
        print(f"{SEVERITY_PREFIX.get(severity, '[*]')} {msg}", file=sys.stderr, flush=True)

    return ui_callback


def _json_default(value):
    return str(value)


async def _with_db(fn, cfg):
    from yemu.storage.db import Database, stale_run_cutoff

    db = Database()
    await db.connect()
    try:
        stale = await db.mark_interrupted(stale_run_cutoff(cfg["analysis"]["timeout"]))
        if stale:
            logger.info(f"Marked {stale} analysis run(s) left running by an earlier YEMU as interrupted")
        return await fn(db)
    finally:
        await db.close()


def cmd_gui(args, cfg):
    from yemu.app import main as gui_main

    return gui_main([sys.argv[0]])


def _exit_code(details):
    # exit codes for pipelines: 3 = malicious, 4 = analysis failed/timed out (verdict incomplete)
    if not details:
        return 1
    if details.get("status") in ("failed", "timeout"):
        return 4
    return 3 if details.get("verdict") == "malicious" else 0


def _fetch_urls(args, cfg):
    """{url: url_fetch.fetch result} for the samples given as URLs; the caller discards the files."""
    from yemu.core import url_fetch

    out = {}
    try:
        for sample in args.sample:
            if url_fetch.looks_like_url(sample):
                print(f"Fetching {sample} from this computer...", file=sys.stderr)
                got = out[sample] = url_fetch.fetch(sample, cfg["url"])
                for i, hop in enumerate(got["chain"], 1):
                    print(f"  {i}. {hop_text(hop)}", file=sys.stderr)
                print(f"  -> {got['filename']} ({got['size']:,} bytes, SHA-256 {got['sha256']})", file=sys.stderr)
    except BaseException:
        for got in out.values():
            url_fetch.discard(got["path"])
        raise
    return out


def _unpack_samples(args, cfg, fetched=None):
    """{sample: (unpacked file, origin)} for the zip and 7z samples; the caller discards the files."""
    out = {}
    try:
        for given in args.sample:
            sample = (fetched or {}).get(given, {}).get("path", given)
            if args.no_unpack or not archives.wants_unpack(sample):
                continue
            listing = archives.list_members(sample, cfg, args.password)
            if listing["encrypted"] and not listing["password"]:
                raise archives.ArchiveError(
                    f"{sample}: none of the passwords opened it; give one with --password "
                    "(or add it to [analysis].archive_passwords)"
                )
            try:
                member = archives.pick(listing, args.member)
            except archives.ArchiveError as e:
                inside = "\n".join(f"  {m['name']}  ({m['size']:,} bytes)" for m in listing["members"][:50])
                raise archives.ArchiveError(f"{sample}: {e}. Choose with --member:\n{inside}") from None
            path = archives.extract(sample, member, listing["password"], cfg)
            out[given] = (path, archives.origin(sample, member, listing))
            print(f"{given}: running {member}", file=sys.stderr)
    except BaseException:
        for path, _origin in out.values():
            archives.discard(path)
        raise
    return out


def cmd_analyze(args, cfg):
    from yemu.core import url_fetch
    from yemu.core.orchestrator import Orchestrator

    for sample in args.sample:
        if url_fetch.looks_like_url(sample):
            if problem := url_fetch.url_problem(sample):
                print(f"Can't analyze {sample}: {problem}", file=sys.stderr)
                return 2
        elif not os.path.isfile(sample):
            problem = "is a folder, not a file" if os.path.isdir(sample) else "not found"
            print(f"Sample {problem}: {sample}", file=sys.stderr)
            return 2
    if args.jobs < 1 or args.jobs > 16:
        print("--jobs must be 1 to 16.", file=sys.stderr)
        return 2

    if args.wait is not None and not 5 <= args.wait <= 86400:
        print("--wait must be 5 to 86400 seconds.", file=sys.stderr)
        return 2
    callback = _printer(quiet=args.json)
    for key, value in (("windows_defender", args.defender), ("windows_defender_scan", args.defender_scan)):
        if value is not None:
            cfg["analysis"][key] = value == "on"
    try:
        if args.timezone is not None:
            cfg["analysis"]["guest_timezone"] = lived_in.check_timezone(args.timezone)
        if args.locale is not None:
            cfg["analysis"]["guest_locale"] = lived_in.check_locale(args.locale)
    except ValueError as e:
        print(f"[X] {e}", file=sys.stderr)
        return 2
    if args.reboot:
        cfg["analysis"]["reboot"] = True
    if args.freesize:
        cfg["analysis"]["max_sample_mb"] = 0
    # more than one at a time: the runs past the first use clones of the VM
    cfg["analysis"]["parallel"] = max(cfg["analysis"]["parallel"], args.jobs)
    backend = create_backend(args.backend or cfg["vm"]["backend"], ui_callback=callback, config=cfg)
    if args.jobs > 1 and not backend.supports_clones:
        print(f"--jobs needs a backend that can clone VMs (qemu); {backend.name} runs one at a time.", file=sys.stderr)
        return 2
    if args.internet:
        if problem := online.problem(cfg, backend, args.internet):
            print(f"No internet run: {problem}.", file=sys.stderr)
            return 2
    many = len(args.sample) > 1
    try:
        fetched = _fetch_urls(args, cfg)
    except url_fetch.FetchError as e:
        print(e, file=sys.stderr)
        return 2
    try:
        unpacked = _unpack_samples(args, cfg, fetched)
    except archives.ArchiveError as e:
        for got in fetched.values():
            url_fetch.discard(got["path"])
        print(e, file=sys.stderr)
        return 2

    async def run(db):
        slots = asyncio.Semaphore(args.jobs)

        async def one(sample):
            name = fetched[sample]["filename"] if sample in fetched else os.path.basename(sample)

            def tagged(msg, severity="INFO"):
                callback(f"[{name}] {msg}" if many else msg, severity)

            async with slots:
                # one orchestrator per run: it keeps per-run state (the YARA engine, the backend's callback)
                orch = Orchestrator(db, vm_manager=backend, ui_callback=tagged, config=cfg)
                local = fetched[sample]["path"] if sample in fetched else os.path.abspath(sample)
                path, origin = unpacked.get(sample, (local, None))
                analysis_id = await orch.run_analysis(
                    str(path),
                    guest_os=args.vm or cfg["vm"]["default_vm"],
                    snapshot_name=args.snapshot or cfg["vm"]["default_snapshot"],
                    run_pcap=args.pcap,
                    internet=args.internet,
                    execution_wait=args.wait,
                    origin=origin,
                    source_url=url_fetch.summary(fetched[sample]) if sample in fetched else None,
                )
                return sample, analysis_id, await db.get_analysis_details(analysis_id) if analysis_id else None

        return await asyncio.gather(*(one(s) for s in args.sample))

    try:
        results = asyncio.run(_with_db(run, cfg))
    finally:
        for path, _origin in unpacked.values():
            archives.discard(path)
        for got in fetched.values():
            url_fetch.discard(got["path"])
    if args.json:
        records = [details for _s, _id, details in results]
        print(json.dumps(records if many else records[0], indent=2, default=_json_default))
    for sample, analysis_id, details in results:
        if not details:
            print(f"Analysis of {sample} failed to start; see messages above.", file=sys.stderr)
        elif not args.json:
            print(f"\nAnalysis #{analysis_id}: {details['filename']}")
            print(f"  status:  {details.get('status')}" + (f"  ({details['error']})" if details.get("error") else ""))
            print(f"  verdict: {details['verdict'] or 'unknown'}")
            print(f"  score:   {details['threat_score'] or 0}/100")
            print(f"  report:  {paths.reports_dir() / f'report_{analysis_id}.json'}")
    codes = [_exit_code(details) for _s, _id, details in results]
    # the worst: couldn't start, then failed, then malicious
    for code in (1, 4, 3):
        if code in codes:
            return code
    return 0


def cmd_export(args, cfg):
    from yemu.core import export
    from yemu.core.report_model import build_report

    async def fetch(db):
        details = await db.get_analysis_details(args.id)
        events = await db.get_analysis_events(args.id) if details else []
        return details, events

    details, events = asyncio.run(_with_db(fetch, cfg))
    if not details:
        print(f"Analysis #{args.id} not found.", file=sys.stderr)
        return 1
    report = build_report(details, events)
    if args.output == "-":
        if args.format == "pdf":
            print("A PDF can't be printed: give a file with --output.", file=sys.stderr)
            return 2
        print(export.export_text(report, args.format))
        return 0
    path = args.output or str(paths.reports_dir() / f"report_{args.id}{export.FORMATS[args.format]}")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    export.write(report, args.format, path, details, events)
    print(path)
    return 0


def cmd_reports(args, cfg):
    rows = asyncio.run(_with_db(lambda db: db.get_recent_analyses(limit=args.limit), cfg))
    if args.json:
        print(json.dumps(rows, indent=2, default=_json_default))
        return 0
    if not rows:
        print("No analyses yet.")
        return 0
    print(f"{'ID':>4}  {'VERDICT':<11} {'SCORE':>5}  {'STATUS':<11} {'STARTED':<26} FILE")
    for r in rows:
        print(
            f"{r['id']:>4}  {(r['verdict'] or 'unknown'):<11} {(r['threat_score'] or 0):>5}  "
            f"{(r.get('status') or '-'):<11} {str(r['started_at'] or ''):<26} {r['filename']}"
        )
    return 0


def cmd_report(args, cfg):
    async def fetch(db):
        details = await db.get_analysis_details(args.id)
        events = await db.get_analysis_events(args.id) if details else []
        return details, events

    details, events = asyncio.run(_with_db(fetch, cfg))
    if not details:
        print(f"Analysis #{args.id} not found.", file=sys.stderr)
        return 1
    for key in ("yara_matches", "report_json", "scoring"):
        if isinstance(details.get(key), str):
            try:
                details[key] = json.loads(details[key])
            except json.JSONDecodeError:
                pass
    details["events"] = events
    print(json.dumps(details, indent=2, default=_json_default))
    return 0


def cmd_delete(args, cfg):
    from yemu.core import removal

    ids = sorted(set(args.id))
    if not args.yes:
        print(
            f"This deletes {len(ids)} analys{'is' if len(ids) == 1 else 'es'} ({', '.join(f'#{i}' for i in ids)}) with "
            "the reports, captures and screenshots. Re-run with --yes to confirm.",
            file=sys.stderr,
        )
        return 2

    async def delete(db):
        code = 0
        for i in ids:
            try:
                found = await removal.delete_analysis(db, i)
            except removal.RemovalError as e:
                print(f"#{i}: not deleted, {e}", file=sys.stderr)
                code = 1
                continue
            if found:
                print(f"#{i}: deleted")
            else:
                print(f"Analysis #{i} not found.", file=sys.stderr)
                code = 1
        return code

    return asyncio.run(_with_db(delete, cfg))


def cmd_similar(args, cfg):
    from yemu.core import similarity

    async def fetch(db):
        if not await db.get_analysis_details(args.id):
            return None
        return await similarity.similar(db, args.id, limit=args.limit)

    found = asyncio.run(_with_db(fetch, cfg))
    if found is None:
        print(f"Analysis #{args.id} not found.", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(found, indent=2, default=_json_default))
    elif not found:
        print(f"No earlier analysis looks like #{args.id}.")
    for row in [] if args.json else found:
        print(f"#{row['id']:<5} {row['verdict']:<10} {row['score']:>3}/100  {row['filename']}")
        for reason in row["reasons"]:
            print(f"       {reason}")
    return 0


def cmd_search(args, cfg):
    from yemu.core import search

    kind, found = asyncio.run(_with_db(lambda db: search.search(db, args.query, limit=args.limit), cfg))
    if args.json:
        print(json.dumps(found, indent=2, default=_json_default))
        return 0 if found else 1
    what = f" (as a {search.KINDS[kind]})" if kind else ""
    if not found:
        print(f"No analysis contains {args.query!r}{what}.")
        return 1
    print(f"{len(found)} analys{'is' if len(found) == 1 else 'es'} contain {args.query!r}{what}:")
    for row in found:
        print(f"#{row['id']:<5} {row['verdict']:<10} {row['score']:>3}/100  {row['filename']}")
        for match in row["matches"]:
            print(f"       {search.describe(match)[:200]}")
        if row["total"] > len(row["matches"]):
            print(f"       and {row['total'] - len(row['matches'])} more")
    return 0


def _backend(args, cfg):
    return create_backend(getattr(args, "backend", None) or cfg["vm"]["backend"], ui_callback=_printer(), config=cfg)


def cmd_list_vms(args, cfg):
    backend = _backend(args, cfg)
    vms = sorted(backend.list_vms())
    if not vms:
        print(f"No VMs on the {backend.name} backend. Create one with: yemu vm create <name>")
    from yemu.core import vm_records

    for vm in vms:
        snaps = backend.list_snapshots(vm)
        print(f"{vm}  [{backend.name}]  snapshots: {', '.join(snaps) or '-'}")
        if warning := vm_records.evaluation_warning(backend, vm):
            print(f"  ! {warning}")
    return 0


def cmd_vm_catalog(args, cfg):
    for key, d in CATALOG.items():
        print(f"{key:<10} {d.label:<22} {d.base} family")
    latest = VMProvisioner.WINDOWS_LATEST
    others = ", ".join(v for v in VMProvisioner.WINDOWS_ISOS if v != latest)
    label = f"Windows 11 {latest}"
    print(f"{'windows':<10} {label:<22} 90-day evaluation; Procmon traces it (--windows-version {others})")
    return 0


def _preset_args(p):
    p.add_argument(
        "--presets",
        help="software to install, comma-separated: browser, pdf, archive, office, or none "
        "(default: [vm].presets, browser,pdf,archive)",
    )
    p.add_argument(
        "--plain", action="store_true", help="no owner, documents, recent files or browser history in the guest"
    )


def cmd_vm_create(args, cfg):
    from yemu.core.provisioning import ProvisioningError, provision_vm

    backend = _backend(args, cfg)
    if backend.name == "mock":
        print("No real VM backend available (install QEMU, or libvirt on Linux). See `yemu doctor`.", file=sys.stderr)
        return 2

    last = {"pct": -1}

    def progress(msg, fraction):
        if msg:
            print(f"[*] {msg}", file=sys.stderr, flush=True)
        elif fraction is not None and int(fraction * 100) != last["pct"]:
            last["pct"] = int(fraction * 100)
            print(f"\r    {last['pct']:3d}%", end="", file=sys.stderr, flush=True)

    try:
        password = asyncio.run(
            provision_vm(
                backend,
                args.name,
                distro=args.distro,
                desktop=not args.no_desktop,
                ram_mb=args.ram,
                cpus=args.cpus,
                disk_gb=args.disk,
                analysis_network=cfg["network"]["name"],
                snapshot_name=cfg["vm"]["default_snapshot"],
                progress=progress,
                windows_iso=args.iso,
                windows_version=args.windows_version,
                debloat=not args.keep_bloat,
                presets=cfg["vm"]["presets"] if args.presets is None else args.presets,
                furnish=cfg["vm"]["furnish"] and not args.plain,
            )
        )
    except (ProvisioningError, RuntimeError, OSError, ValueError) as e:
        print(f"\n[X] VM preparation failed: {e}", file=sys.stderr)
        return 1
    print(f"\nVM '{args.name}' is ready on the {backend.name} backend.")
    print(f"Guest login: analyst / {password} (interactive sessions set a fresh one)")
    if args.name != cfg["vm"]["default_vm"]:
        print(f'Tip: set default_vm = "{args.name}" under [vm] in {paths.config_file()}')
    return 0


def cmd_vm_furnish(args, cfg):
    from yemu.core.provisioning import ProvisioningError, furnish_vm

    backend = _backend(args, cfg)
    if backend.name == "mock":
        print("No real VM backend available (install QEMU, or libvirt on Linux). See `yemu doctor`.", file=sys.stderr)
        return 2

    def progress(msg, fraction):
        if msg:
            print(f"[*] {msg}", file=sys.stderr, flush=True)

    try:
        asyncio.run(
            furnish_vm(
                backend,
                args.name,
                presets=cfg["vm"]["presets"] if args.presets is None else args.presets,
                furnish=not args.plain,
                snapshot_name=cfg["vm"]["default_snapshot"],
                analysis_network=cfg["network"]["name"],
                progress=progress,
            )
        )
    except (ProvisioningError, RuntimeError, OSError, ValueError) as e:
        print(f"[X] Furnishing failed: {e}", file=sys.stderr)
        return 1
    print(f"VM '{args.name}' is furnished; its '{cfg['vm']['default_snapshot']}' snapshot was taken again.")
    return 0


def cmd_vm_start(args, cfg):
    backend = _backend(args, cfg)
    ok = asyncio.run(backend.start_vm(args.name, display=args.console))
    if ok and args.console:
        asyncio.run(backend.open_gui(args.name))
    print(f"{args.name}: {'started' if ok else 'failed to start'}")
    return 0 if ok else 1


def cmd_vm_stop(args, cfg):
    ok = asyncio.run(_backend(args, cfg).stop_vm(args.name))
    print(f"{args.name}: {'stopped' if ok else 'failed to stop'}")
    return 0 if ok else 1


def cmd_vm_delete(args, cfg):
    backend = _backend(args, cfg)
    if not hasattr(backend, "delete_vm"):
        print(f"Deleting VMs is not supported on the {backend.name} backend; use virsh/virt-manager.", file=sys.stderr)
        return 2
    if not args.yes:
        print(f"This deletes VM '{args.name}' and its disk. Re-run with --yes to confirm.", file=sys.stderr)
        return 2
    if not asyncio.run(backend.delete_vm(args.name)):
        print(f"No VM named '{args.name}' on the {backend.name} backend (see `yemu vm list`).", file=sys.stderr)
        return 1
    print(f"{args.name}: deleted")
    return 0


def _adhoc_source(args):
    """The one source given by --package or --repo, or None to sync every configured source."""
    if args.package:
        if args.branch:
            args.parser.error("--branch only applies to --repo")
        return {"source": "yara-forge", "package": args.package, "ref": args.ref or ""}
    if args.repo:
        return {
            "source": "github-repo",
            "repo_url": args.repo,
            "branch": args.branch or "master",
            "ref": args.ref or "",
        }
    if args.branch or args.ref:
        args.parser.error("--branch and --ref need --package or --repo (configured sources take ref from config)")
    return None


def _progress(current, total, filename):
    print(f"\r[{current}/{total}] {filename[:60]:<60}", end="", file=sys.stderr, flush=True)


def _print_synced(manifest):
    print(
        f"{manifest['set_name']} @ {manifest['commit']}: {manifest['file_count']} rule file(s), "
        f"{len(manifest['skipped_files'])} skipped"
    )


def _sync_all_rules(cfg):
    """Sync every configured source and print the outcome. Returns 1 if any source failed."""
    from yemu.core.yara_sync import sync_sources

    result = sync_sources(cfg["rules"], progress_callback=_progress)
    print(file=sys.stderr)
    for manifest in result["synced"]:
        _print_synced(manifest)
    for failure in result["failed"]:
        print(f"{failure['set_name']}: sync failed: {failure['error']}", file=sys.stderr)
    for name in result["removed"]:
        print(f"Removed {name} (no longer in [rules].sources)")
    return max(1 if result["failed"] else 0, _sync_capa_rules())


def _sync_capa_rules():
    """The capa rules for the installed capa (skipped without capa). Returns 1 on failure."""
    from yemu.core import capa_scan

    if capa_scan.version() is None:
        return 0
    try:
        count = capa_scan.sync_rules()
    except (capa_scan.CapaError, OSError) as e:
        print(f"capa rules: sync failed: {e}", file=sys.stderr)
        return 1
    print(f"capa rules: v{capa_scan.version()}, {count} rules")
    return 0


def cmd_sync_rules(args, cfg):
    from yemu.core.yara_sync import RuleSyncError, syncs_from_config

    source = _adhoc_source(args)
    try:
        if source is None:
            return _sync_all_rules(cfg)
        sync = syncs_from_config({**cfg["rules"], "sources": [source]})[0]
        manifest = sync.sync(progress_callback=_progress)
        print(file=sys.stderr)
        _print_synced(manifest)
        if sync.set_name not in {s.set_name for s in syncs_from_config(cfg["rules"])}:
            print(f"Note: {sync.set_name} is not in [rules].sources, so the next full sync removes it.")
    except (RuleSyncError, OSError) as e:
        print(f"\nRule sync failed: {e}", file=sys.stderr)
        return 1
    return 0


def cmd_update(args, cfg):
    from yemu.core import updates
    from yemu.core.yara_sync import RuleSyncError, synced_sets, syncs_from_config

    what = args.what
    rc = 0
    if what == "suricata":
        from yemu.core import suricata

        try:
            m = suricata.update_rules(cfg["suricata"])
        except suricata.SuricataError as e:
            print(f"Suricata rule update failed: {e}", file=sys.stderr)
            return 1
        print(f"Suricata rules: {m['rules']:,} from {m['source']} (SHA-256 {m['sha256'][:16]}...) in {m['path']}")
        return 0
    if what == "sigma":
        from yemu.core import sigma

        try:
            st = sigma.update(lambda i, n: print(f"\rConverting Sigma rules: {i}/{n}", end="", flush=True))
        except sigma.SigmaError as e:
            print(f"\nSigma rule update failed: {e}", file=sys.stderr)
            return 1
        print(f"\rSigma rules: {st['rules']:,} usable from SigmaHQ {st['release']} (SHA-256 checked); "
              f"{st['failed']} couldn't be converted")  # fmt: skip
        return 0
    if what in ("check", "rules"):
        synced = synced_sets()
        print("YARA rules:")
        for sync in syncs_from_config(cfg["rules"]):
            m = synced.get(sync.set_name)
            print(f"  {sync.set_name}: " + (f"{m['commit']} (synced {m['timestamp'][:10]})" if m else "never synced"))
        due = updates.rules_update_due(cfg)
        if what == "rules" and (due or args.force):
            try:
                rc = _sync_all_rules(cfg)
            except (RuleSyncError, OSError) as e:
                print(f"Rule update failed: {e}", file=sys.stderr)
                rc = 1
        elif what == "rules":
            print(
                f"Rules are up to date (next update after {cfg['rules']['update_interval_days']} days; "
                "--force to sync now)"
            )
        elif due:
            print("  -> a rule update is due: run `yemu update rules`")

    if what in ("check", "app"):
        try:
            release = updates.check_for_app_update(cfg["updates"]["include_prereleases"])
        except updates.UpdateError as e:
            print(f"App update check failed: {e}", file=sys.stderr)
            return 1
        if not release:
            print(f"YEMU {__version__} is the latest version.")
            return rc
        print(f"YEMU {release['version']} is available (you have {__version__}): {release['url']}")
        if what == "check":
            print("  -> run `yemu update app` to download it")
            return rc
        kind = updates.install_kind()
        asset = updates.pick_asset(release, kind)
        if not asset or kind in ("pip", "bundle-linux"):
            print(updates.manual_update_hint(release, kind))
            return rc
        path = updates.download_update(
            release,
            asset,
            progress=lambda d, t: print(
                f"\r  {d / 1048576:.1f} / {t / 1048576:.1f} MB", end="", file=sys.stderr, flush=True
            ),
        )
        print(f"\nDownloaded and verified: {path}")
        if kind == "installer":
            updates.launch_installer(path)
            print("The installer is starting; close YEMU if it is open.")
    return rc


def cmd_intel_status(args, cfg):
    from yemu.core import threat_intel

    icfg = cfg["intel"]
    print(f"Threat intelligence (abuse.ch): {'on' if icfg['enabled'] else 'off ([intel].enabled)'}")
    for f in threat_intel.feed_status(icfg):
        note = f" - {f['blocked']}" if f["blocked"] else ""
        print(f"  {f['name']:<14} {f['count']:>7} indicators, updated {threat_intel.age_text(f['updated'])}{note}")
    if not threat_intel.auth_key(icfg):
        print("Get a free Auth-Key at https://auth.abuse.ch and set [intel].auth_key (or YEMU_ABUSECH_KEY).")
    return 0


def cmd_intel_update(args, cfg):
    from yemu.core import threat_intel

    result = threat_intel.update(cfg["intel"], progress=lambda msg: print(msg, file=sys.stderr))
    for name, count in result["updated"]:
        print(f"  {name}: {count} indicators")
    for name, why in result["failed"]:
        print(f"  {name}: not updated, {why}", file=sys.stderr)
    return 0 if result["updated"] or not result["failed"] else 1


def cmd_intel_lookup(args, cfg):
    from yemu.core import threat_intel

    index = threat_intel.IntelIndex(cfg["intel"])
    if not len(index):
        print("No lists downloaded yet: run `yemu intel update`.", file=sys.stderr)
        return 1
    results = index.lookup_many(args.indicators)
    for value, matches in results.items():
        for m in matches:
            what = " / ".join(x for x in (m["malware"], m["threat"]) if x) or "listed"
            print(f"{value}: {what} ({m['source']}{', last seen ' + m['seen'] if m.get('seen') else ''})")
        if not matches:
            print(f"{value}: not on any list")
    return 0 if any(results.values()) else 2


def cmd_calibrate_export(args, cfg):
    from yemu.core import calibration

    async def fetch(db):
        details = await db.get_analysis_details(args.id)
        return details, (await db.get_analysis_events(args.id) if details else [])

    details, events = asyncio.run(_with_db(fetch, cfg))
    if not details:
        print(f"Analysis #{args.id} not found.", file=sys.stderr)
        return 1
    name = args.name or f"analysis-{args.id}"
    case = calibration.case_from_analysis(details, events, args.expect, name, note=args.note)
    path = calibration.save_case(case, args.dir or paths.data_dir() / "corpus")
    print(f"Saved {name} ({len(case['events'])} events, expects {'/'.join(case['expect'])}) to {path}")
    return 0


def cmd_calibrate_run(args, cfg):
    from yemu.core import calibration

    directory = args.dir or paths.data_dir() / "corpus"
    cases = calibration.load_corpus(directory)
    if not cases:
        print(f"No cases in {directory}: add some with `yemu calibrate export <analysis id> --expect <verdict>`.")
        return 1
    results = calibration.evaluate(cases, cfg["scoring"])
    for r in results:
        mark = "ok  " if r["ok"] else "MISS"
        print(f"  {mark} {r['name']:<28} {r['score']:>3} {r['verdict']:<10} expected {'/'.join(r['expect'])}")
        if not r["ok"] and args.verbose:
            for reason in r["reasons"]:
                print(f"         - {reason['text'][:110]}")
    misses, confusion = calibration.summary(results)
    print(f"\n{len(results) - len(misses)}/{len(results)} cases get the expected verdict.")
    print("  expected:  got:  " + "".join(f"{v:>12}" for v in calibration.VERDICTS))
    for label, row in confusion.items():
        print(f"  {label:<16}" + "".join(f"{row[v]:>12}" for v in calibration.VERDICTS))
    if args.search:
        print("\nBest weight sets (misses, smallest margin, changes from your config):")
        for n, margin, weights in calibration.search(cases, cfg["scoring"]):
            changed = {k: v for k, v in weights.items() if v != cfg["scoring"].get(k)}
            print(f"  {n} misses, margin {margin:>3}: {changed or 'your current weights'}")
    return 0 if not misses else 1


def cmd_benchmark(args, cfg):
    from yemu.core import benchmark

    try:
        manifest = benchmark.load_manifest(args.manifest)
    except benchmark.ManifestError as e:
        print(f"[X] {e}", file=sys.stderr)
        return 2
    out_dir = args.out or paths.data_dir() / "benchmark" / manifest["name"]
    backend = create_backend(args.backend or cfg["vm"]["backend"], ui_callback=_printer(quiet=True), config=cfg)
    print(f"Benchmark {manifest['name']}: {len(manifest['samples'])} file(s) on the {backend.name} backend")

    async def go(db):
        if args.rescore:
            return await benchmark.rescore(manifest, db, cfg, out_dir, notify=print)
        return await benchmark.run(manifest, db, backend, cfg, out_dir, notify=print, fresh=args.fresh)

    if args.rescore and not benchmark.load_results(out_dir):
        print(f"Nothing to score again: no results in {out_dir}.", file=sys.stderr)
        return 2
    summary = asyncio.run(_with_db(go, cfg))
    if args.rescore:
        out_dir = Path(out_dir) / "rescored"
    print(
        f"\nAccuracy {benchmark.pct(summary['accuracy'])} ({summary['correct']}/{summary['scored']}), "
        f"{len(summary['false_positives'])} false positive(s), {len(summary['false_negatives'])} false negative(s), "
        f"{len(summary['failed'])} failed"
    )
    print(f"Table: {Path(out_dir) / 'results.md'}")
    return 0 if not summary["failed"] else 4


def cmd_paths(args, cfg):
    for name, value in paths.summary().items():
        print(f"{name:<14} {value}")
    return 0


def cmd_config(args, cfg):
    if args.init:
        path, written = yemu_config.write_template(overwrite=args.force)
        print(f"{'Wrote' if written else 'Already exists (use --force to overwrite)'}: {path}")
        return 0 if written else 1
    print(f"# effective config (file: {paths.config_file()})")
    print(json.dumps(yemu_config.redacted(cfg), indent=2))
    return 0


def _check(label, ok, detail=""):
    print(f"  [{'ok' if ok else '--'}] {label}{': ' + detail if detail else ''}")
    return ok


def cmd_cleanup(args, cfg):
    from yemu.core import memory_forensics

    days = None if args.all else args.older_than if args.older_than is not None else cfg["memory"]["cleanup_days"]
    before = memory_forensics.dump_usage()
    count, freed = memory_forensics.cleanup(days)
    which = "all memory dumps" if days is None else f"memory dumps older than {days} days"
    print(f"Deleted {count} of {before[0]} ({which}), {freed / 2**30:.1f} GB freed.")
    mode = cfg["memory"]["cleanup"]
    print(f"Automatic cleanup is {'on' if mode == 'auto' else 'off'} ([memory].cleanup = \"{mode}\").")
    return 0


def cmd_doctor(args, cfg):
    print(f"YEMU {__version__} on {platform.system()} {platform.release()} / Python {platform.python_version()}")
    print("\nCore (all platforms):")
    _check("Python >= 3.10", sys.version_info >= (3, 10), platform.python_version())
    for mod in ("yara", "aiosqlite", "reportlab", "requests", "scapy", "platformdirs"):
        try:
            __import__(mod)
            _check(mod, True)
        except Exception as e:
            _check(mod, False, str(e).splitlines()[0])
    _check("built-in rules", paths.BUILTIN_RULES_FILE.is_file(), str(paths.BUILTIN_RULES_FILE))
    from yemu.core import capa_scan

    if capa_scan.version() is None:
        _check("capa (capabilities, ATT&CK)", False, "not installed: pip install flare-capa")
    else:
        ready = capa_scan.rules_ready()
        detail = f"{capa_scan.version()}, rules " + ("ready" if ready else "not downloaded: yemu sync-rules")
        _check("capa (capabilities, ATT&CK)", ready, detail)
    from yemu.core import memory_forensics

    command = memory_forensics.volatility_command(cfg["memory"])
    if not cfg["memory"]["enabled"]:
        _check("Volatility 3 (memory forensics)", True, "turned off ([memory].enabled)")
    else:
        _check(
            "Volatility 3 (memory forensics)",
            bool(command),
            " ".join(command[:1]) if command else "not found: pip install volatility3, or set [memory].volatility",
        )

    from yemu.core import suricata

    found, rules = suricata.binary(cfg["suricata"]), suricata.rules_status(cfg["suricata"])
    if not cfg["suricata"]["enabled"]:
        _check("Suricata (network signatures)", True, "turned off ([suricata].enabled)")
    else:
        _check(
            "Suricata (network signatures)",
            bool(found and rules),
            (
                f"{found}; {rules['rules']:,} rules ({rules['source']})"
                if rules
                else f"{found}; no rules: yemu update suricata"
            )
            if found
            else "not installed (optional): see README, Suricata",
        )

    from yemu.core import sigma

    st = sigma.status()
    if not cfg["sigma"]["enabled"]:
        _check("Sigma rules", True, "turned off ([sigma].enabled)")
    else:
        _check(
            "Sigma rules",
            bool(st),
            f"{st['rules']:,} from SigmaHQ {st['release']}" if st else "none yet: yemu update sigma",
        )

    print("\nDesktop app:")
    try:
        import PySide6

        _check("PySide6 (Qt)", True, PySide6.__version__)
    except Exception as e:
        _check("PySide6 (Qt)", False, f"{type(e).__name__}: pip install PySide6")

    print("\nVM backend (qemu, works on Windows and Linux):")
    from yemu.core.qemu_backend import QemuBackend

    qemu = QemuBackend(config=cfg)
    _check(
        "qemu-system-x86_64",
        bool(qemu.qemu_system),
        qemu.qemu_system or "not found (install QEMU or set [qemu].bin_dir)",
    )
    _check("qemu-img", bool(qemu.qemu_img), qemu.qemu_img or "not found")
    if qemu.qemu_system:
        accel = qemu.accel
        _check(
            "hardware acceleration",
            accel != "tcg",
            accel
            if accel != "tcg"
            else "tcg only: enable Windows Hypervisor Platform (Windows) or /dev/kvm access (Linux)",
        )
    try:
        import pycdlib  # noqa: F401

        _check("cloud-init ISO builder", True, "pycdlib")
    except ImportError:
        tool = VMProvisioner._find_mkisofs()
        _check("cloud-init ISO builder", bool(tool), tool or "install pycdlib or genisoimage")

    print("\nVM backend (libvirt, Linux only):")
    if os.name != "posix":
        print("  Not applicable on Windows. Use the qemu backend above, or run YEMU inside WSL2.")
    else:
        if _is_wsl():
            print("  Running inside WSL2.")
            systemd = os.path.isdir("/run/systemd/system")
            _check(
                "systemd (needed by libvirtd)",
                systemd,
                "" if systemd else "add [boot] systemd=true to /etc/wsl.conf, then run `wsl --shutdown`",
            )
        _check("/dev/kvm", os.path.exists("/dev/kvm"))
        for tool in ("virsh", "qemu-img", "virt-copy-in", "virt-viewer"):
            _check(tool, programs.which(tool) is not None)
        try:
            import libvirt  # noqa: F401
        except ImportError:
            # the bundle carries the bindings but uses the system's libvirt client library
            hint = (
                "the libvirt client library is missing: install libvirt (sudo apt install libvirt-daemon-system "
                "libvirt-clients, or scripts/setup_linux.sh)"
                if getattr(sys, "frozen", False)
                else "install python3-libvirt (or pip install libvirt-python)"
            )
            _check("libvirt-python", False, hint)
        else:
            _check("libvirt-python", True)
            from yemu.core.vm_manager import VMManager

            try:
                VMManager()._get_conn()
                _check("libvirt connection", True, "connected")
            except Exception as e:
                _check("libvirt connection", False, str(e).splitlines()[0])

    chosen = create_backend(cfg["vm"]["backend"], config=cfg)
    print(f"\nSelected backend ([vm].backend = {cfg['vm']['backend']}): {chosen.name}")
    from yemu.core import vm_records

    try:
        windows = [vm for vm in sorted(chosen.list_vms()) if chosen.guest_os(vm) == "windows"]
    except Exception as e:
        windows = []
        print(f"  Could not list its VMs: {e}")
    for vm in windows:
        warning = vm_records.evaluation_warning(chosen, vm)
        start = vm_records.evaluation_start(chosen, vm)
        _check(
            f"{vm}: Windows evaluation",
            warning is None,
            warning or (f"started {start:%d %b %Y}, 90 days" if start else "not the evaluation, or start not known"),
        )
    return 0


def _is_wsl():
    try:
        with open("/proc/version", encoding="utf-8") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


def build_parser():
    parser = argparse.ArgumentParser(prog="yemu", description="YEMU malware analysis sandbox")
    parser.add_argument("--version", action="version", version=f"yemu {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("gui", help="launch the desktop app").set_defaults(func=cmd_gui)

    p = sub.add_parser("analyze", help="detonate a sample and print the verdict")
    p.add_argument("sample", nargs="+", help="one or more files, or http(s):// URLs to fetch and analyze")
    p.add_argument("--jobs", "-j", type=int, default=1, help="analyses at a time (past the first, on VM clones)")
    p.add_argument("--vm", help="VM name (default from config)")
    p.add_argument("--snapshot", help="snapshot to revert to (default from config)")
    p.add_argument("--pcap", action="store_true", help="capture guest traffic")
    p.add_argument(
        "--internet",
        choices=EXITS,
        help="DANGER: let this sample reach the real internet through your Tor, proxy or VPN (set in [internet])",
    )
    p.add_argument("--wait", type=int, metavar="SECONDS", help="most seconds the sample runs (default from config)")
    p.add_argument("--backend", choices=BACKENDS, help="override [vm].backend")
    p.add_argument("--json", action="store_true", help="print the analysis record as JSON")
    p.add_argument("--defender", choices=("on", "off"), help="Windows guests: Defender real-time protection")
    p.add_argument("--defender-scan", choices=("on", "off"), help="Windows guests: Defender may scan the sample")
    p.add_argument("--timezone", help="the guest's time zone for this run, e.g. Europe/Berlin (IANA name)")
    p.add_argument("--locale", help="the guest's locale for this run, e.g. de-DE")
    p.add_argument(
        "--reboot",
        action="store_true",
        help="Windows guests: restart Windows after the sample's wait and watch what starts at logon "
        "([analysis].reboot_wait seconds)",
    )
    p.add_argument("--member", help="the file to run from a zip or 7z sample (needed when it holds several)")
    p.add_argument("--password", help="the archive's password (tried before [analysis].archive_passwords)")
    p.add_argument("--no-unpack", action="store_true", help="run a zip or 7z sample as it is, without unpacking it")
    p.add_argument("--freesize", action="store_true", help="take a sample of any size (skips max_sample_mb)")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("reports", help="list recent analyses")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_reports)

    p = sub.add_parser("report", help="print one analysis with its events as JSON")
    p.add_argument("id", type=int)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("delete", help="delete analyses with their reports, captures and screenshots")
    p.add_argument("id", type=int, nargs="+")
    p.add_argument("--yes", action="store_true", help="really delete them")
    p.set_defaults(func=cmd_delete)

    p = sub.add_parser("similar", help="list earlier analyses like this one (TLSH, shared indicators and YARA rules)")
    p.add_argument("id", type=int)
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_similar)

    p = sub.add_parser(
        "search",
        help="find analyses by hash, domain, IP, URL, file path, registry key, command line, ATT&CK ID or rule",
        description="Searches every analysis on this machine. A hash, ATT&CK ID, IP or domain is matched as one; "
        "anything else as a piece of any value. Pick the kind with a prefix: "
        "hash:, filename:, domain:, ip:, url:, path:, registry:, cmdline:, attack:, yara:, signature:.",
    )
    p.add_argument(
        "query",
        help='e.g. evil.example.com, T1547, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", yara:UPX',
    )
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_search)

    p = sub.add_parser("export", help="export one analysis as HTML, STIX 2.1, a MISP event, JSON or PDF")
    p.add_argument("id", type=int)
    p.add_argument("--format", "-f", choices=["html", "stix", "misp", "json", "pdf"], default="html")
    p.add_argument("--output", "-o", help="file to write (default: the reports folder); - prints it")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("list-vms", help="list VMs and snapshots (same as `yemu vm list`)")
    p.add_argument("--backend", choices=BACKENDS)
    p.set_defaults(func=cmd_list_vms)

    vm = sub.add_parser("vm", help="create and manage analysis VMs")
    vm_sub = vm.add_subparsers(dest="vm_command", required=True)
    p = vm_sub.add_parser("catalog", help="list the base distros `vm create` can build")
    p.set_defaults(func=cmd_vm_catalog)
    p = vm_sub.add_parser("list", help="list VMs and snapshots")
    p.add_argument("--backend", choices=BACKENDS)
    p.set_defaults(func=cmd_list_vms)
    p = vm_sub.add_parser("create", help="download a cloud image and build an isolated analysis VM")
    p.add_argument("name")
    p.add_argument(
        "--distro",
        choices=(*CATALOG, "windows"),
        default="ubuntu",
        help="base image: " + ", ".join(f"{k} ({d.label}, {d.base} family)" for k, d in CATALOG.items()),
    )
    p.add_argument("--no-desktop", action="store_true", help="skip the XFCE desktop (faster to build and boot)")
    p.add_argument(
        "--keep-bloat",
        action="store_true",
        help="Windows only: keep the consumer apps, telemetry and background tasks YEMU normally removes",
    )
    p.add_argument("--iso", help="Windows only: install from this Windows 11 ISO instead of the evaluation download")
    p.add_argument(
        "--windows-version",
        type=str.upper,
        choices=tuple(VMProvisioner.WINDOWS_ISOS),
        help=f"Windows only: the evaluation to install (default {VMProvisioner.WINDOWS_LATEST}, the newest)",
    )
    _preset_args(p)
    p.add_argument("--ram", type=int, help="MiB (default 3072, Windows 6144)")
    p.add_argument("--cpus", type=int, help="default 2, Windows 4")
    p.add_argument("--disk", type=int, help="GiB (default 20, Windows 128)")
    p.add_argument("--backend", choices=BACKENDS)
    p.set_defaults(func=cmd_vm_create)
    p = vm_sub.add_parser(
        "furnish", help="install software presets in an existing VM and make it look used, then snapshot it again"
    )
    p.add_argument("name")
    _preset_args(p)
    p.add_argument("--backend", choices=BACKENDS)
    p.set_defaults(func=cmd_vm_furnish)
    p = vm_sub.add_parser("start", help="boot a VM")
    p.add_argument("name")
    p.add_argument("--console", action="store_true", help="show the VM's screen in a window")
    p.add_argument("--backend", choices=BACKENDS)
    p.set_defaults(func=cmd_vm_start)
    p = vm_sub.add_parser("stop", help="power a VM off")
    p.add_argument("name")
    p.add_argument("--backend", choices=BACKENDS)
    p.set_defaults(func=cmd_vm_stop)
    p = vm_sub.add_parser("delete", help="delete a VM and the disks YEMU made for it")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--backend", choices=BACKENDS)
    p.set_defaults(func=cmd_vm_delete)

    p = sub.add_parser("sync-rules", help="download YARA rules now from every source in [rules].sources")
    one = p.add_mutually_exclusive_group()
    one.add_argument("--package", choices=("core", "extended", "full"), help="sync only this YARA Forge package")
    one.add_argument("--repo", help="sync only this GitHub repository (github.com/<owner>/<repo>)")
    p.add_argument("--branch", help="with --repo: branch to sync")
    p.add_argument("--ref", help="with --package/--repo: pin a release tag / commit")
    p.set_defaults(func=cmd_sync_rules, parser=p)

    intel = sub.add_parser("intel", help="known-bad IPs, domains, URLs and hashes from abuse.ch (matched locally)")
    intel_sub = intel.add_subparsers(dest="intel_command", required=True)
    intel_sub.add_parser("status", help="show the downloaded lists").set_defaults(func=cmd_intel_status)
    intel_sub.add_parser("update", help="download the lists now").set_defaults(func=cmd_intel_update)
    p = intel_sub.add_parser("lookup", help="check IPs, domains, URLs or hashes against the downloaded lists")
    p.add_argument("indicators", nargs="+")
    p.set_defaults(func=cmd_intel_lookup)

    cal = sub.add_parser("calibrate", help="check the [scoring] weights against labelled analyses")
    cal_sub = cal.add_subparsers(dest="calibrate_command", required=True)
    p = cal_sub.add_parser("export", help="save a stored analysis as a labelled case")
    p.add_argument("id", type=int)
    p.add_argument("--expect", required=True, nargs="+", choices=("clean", "suspicious", "malicious"))
    p.add_argument("--name", help="case name (default: analysis-<id>)")
    p.add_argument("--note", default="", help="what the sample is")
    p.add_argument("--dir", type=Path, help="corpus folder (default: <data>/corpus)")
    p.set_defaults(func=cmd_calibrate_export)
    p = cal_sub.add_parser("run", help="score every case with the current weights")
    p.add_argument("dir", type=Path, nargs="?", help="corpus folder (default: <data>/corpus)")
    p.add_argument("--search", action="store_true", help="also try other weights and show the best sets")
    p.add_argument("-v", "--verbose", action="store_true", help="show why each missed case scored as it did")
    p.set_defaults(func=cmd_calibrate_run)

    p = sub.add_parser("benchmark", help="run a labelled set of files and measure the verdicts")
    p.add_argument("manifest", type=Path, help="JSON list of SHA-256, expected verdict and family (see docs)")
    p.add_argument("--out", type=Path, help="results folder (default: <data>/benchmark/<manifest name>)")
    p.add_argument("--backend", choices=BACKENDS, help="override [vm].backend")
    when = p.add_mutually_exclusive_group()
    when.add_argument("--fresh", action="store_true", help="run every file again, not only those not done yet")
    when.add_argument(
        "--rescore", action="store_true", help="score the finished runs again with the current weights; runs nothing"
    )
    p.set_defaults(func=cmd_benchmark)

    p = sub.add_parser("update", help="check for / install YEMU and YARA rule updates")
    p.add_argument(
        "what",
        nargs="?",
        choices=("check", "rules", "app", "suricata", "sigma"),
        default="check",
        help="check (default): report both; rules: sync if due; app: download the new release; "
        "suricata: fetch ET Open for Suricata; sigma: fetch and convert SigmaHQ's rules",
    )
    p.add_argument("--force", action="store_true", help="with `rules`: sync even if not due")
    p.set_defaults(func=cmd_update)

    sub.add_parser("paths", help="show where YEMU stores data").set_defaults(func=cmd_paths)

    p = sub.add_parser("config", help="show effective config, or create a template")
    p.add_argument("--init", action="store_true", help="write a commented config.toml")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_config)

    sub.add_parser("doctor", help="check dependencies for this host").set_defaults(func=cmd_doctor)
    p = sub.add_parser("cleanup", help="delete memory dumps kept or left on disk")
    p.add_argument("what", nargs="?", choices=("dumps",), default="dumps")
    when = p.add_mutually_exclusive_group()
    when.add_argument("--all", action="store_true", help="every dump (default: older than [memory].cleanup_days)")
    when.add_argument("--older-than", type=int, metavar="DAYS", help="dumps older than this many days")
    p.set_defaults(func=cmd_cleanup)
    return parser


def _needs_config(args):
    # `paths` and `config --init` must work with a broken config.toml so the user can find and reset it;
    # the desktop app reports config errors in its own dialog
    return not (args.func in (cmd_paths, cmd_gui) or (args.func is cmd_config and args.init))


def main(argv=None):
    programs.harden()
    terminal.protect()
    parser = build_parser()
    args = parser.parse_args(argv)
    from yemu.logging_setup import FILE_ONLY, setup_logging

    log_file = setup_logging(
        console_level=logging.DEBUG if args.verbose else logging.WARNING,
        file_level=logging.DEBUG if args.verbose else logging.INFO,
    )
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        cfg = yemu_config.load()
    except yemu_config.ConfigError as e:
        if _needs_config(args):
            logger.error(f"Config error: {e}", extra=FILE_ONLY)
            print(f"Config error: {e}", file=sys.stderr)
            return 2
        cfg = copy.deepcopy(yemu_config.DEFAULTS)
    try:
        return args.func(args, cfg)
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except Exception as e:
        logger.exception(f"yemu {args.command} failed", extra={} if args.verbose else FILE_ONLY)
        print(f"Error: {type(e).__name__}: {e} (details in {log_file})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
