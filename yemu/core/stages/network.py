"""The fake internet in the guest, and what to do when a sample reaches for a real address."""

import asyncio
import json
import os
import tempfile
import time

from yemu import paths
from yemu.core import (
    tls_ca,
)
from yemu.core.qemu_backend import RELAY_GUEST_PORT
from yemu.core.relay import Relay, relayable
from yemu.core.stages.common import ASK_TIMEOUT, FAKENET, FAKENET_SCRIPT, Stage, fake_ips, q
from yemu.core.vm_backend import GuestCommandError


def fakenet_rows(lines):
    """The fake internet's log. It comes from the guest: a line that isn't a record costs that line only."""
    rows = []
    for line in lines:
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(row, dict):
            stamp = row.get("time")
            row["time"] = stamp if isinstance(stamp, (int, float)) and 0 <= stamp < 1e11 else 0
            rows.append(row)
    return rows


class Network(Stage):
    async def _start_fakenet(self, run):
        if run.internet:  # the real one answers
            return
        if (
            not run.windows
            and (await self._cmd(run, "command -v python3 >/dev/null && command -v nft >/dev/null && echo ok")).strip()
            != "ok"
        ):
            self._notify_ui("The fake internet needs python3 and nft in the guest; the sample runs offline.", "WARN")
            return
        fcfg, sep = self.config["fakenet"], "\\" if run.windows else "/"
        script, settings = f"{run.workdir}{sep}fakenet.py", f"{run.workdir}{sep}fakenet.json"
        settings_json = dict(fcfg)
        if run.windows:
            settings_json["control"] = run.fakenet_control
            relay_port = (getattr(self.vm_manager, "_run_state", lambda _: None)(run.guest_os) or {}).get("relay_port")
            if fcfg["relay_proxy"] and relay_port:
                settings_json["relay_port"] = RELAY_GUEST_PORT
                run.relay = Relay(relay_port, fcfg["relay_proxy"], self._notify_ui)
                run.relay_task = asyncio.create_task(run.relay.run())
            elif fcfg["relay_proxy"]:
                self._notify_ui("The real-internet relay needs the QEMU backend; it is off for this run.", "WARN")
        ca = None
        if fcfg["tls"] == "decrypt":
            try:  # a CA for this run only: the guest trusts it, and the fake internet signs with it
                ca = await asyncio.to_thread(tls_ca.make)
                settings_json.update(ca["settings"])
            except Exception as e:  # noqa: BLE001  (decryption is a bonus: the fake internet still runs)
                self._notify_ui(f"Could not make a CA for HTTPS decryption ({e}); TLS is only logged.", "WARN")
                settings_json["tls"] = "close"
        fd, local = tempfile.mkstemp(prefix="yemu-fakenet-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(settings_json, f)
        try:
            copied = await self.vm_manager.inject_file_via_agent(
                run.guest_os, str(FAKENET_SCRIPT), script
            ) and await self.vm_manager.inject_file_via_agent(run.guest_os, local, settings)
        finally:
            os.remove(local)
        if not copied:
            self._notify_ui("Could not copy the fake internet into the guest; the sample runs offline.", "WARN")
            return
        if ca:
            await self._trust_ca(run, ca)
        ports = fcfg["tcp_ports"]
        if run.windows:
            ips = sorted({fcfg["answer_ip"]} | {o["ip"] for o in fcfg["dns_overrides"] if o.get("ip")})
            ready = await run.windows.start_fakenet(ips, ports, script, settings)
            run.fakenet_start = (ips, ports, script, settings)
            every = "the common malware TCP ports"
        else:
            log = q(run.fakenet_log)
            tcp_match = f"tcp dport {{ {', '.join(map(str, ports))} }}" if ports else "meta l4proto tcp"
            await self._cmd(
                run, f"(nohup python3 {q(script)} {log} {q(settings)} 127.0.0.1:5353 127.0.0.1:8080 >/dev/null 2>&1 &)"
            )
            setup = FAKENET.replace("{tcp_match}", tcp_match)
            ready = await self._cmd(
                run, f"for i in $(seq 40); do [ -f {log}.ready ] && break; sleep 0.25; done; {setup}"
            )
            every = "every TCP port"
        if ready.strip().endswith("ok"):
            run.fakenet = True
            names = (
                f"every name resolves to {fcfg['answer_ip']}"
                if fcfg["unknown_names"] == "fake"
                else "only overridden names resolve"
            )
            where = f"ports {', '.join(map(str, ports))}" if ports else every
            self._notify_ui(f"Fake internet is up: {names}; {where} answered.")
            lines = [line[9:].split() for line in ready.splitlines() if line.startswith("unbound: ")]
            unbound: list[str] = lines[0] if lines else []
            if unbound:  # ports the guest OS itself holds
                more = f" and {len(unbound) - 6} more" if len(unbound) > 6 else ""
                self._notify_ui(f"The fake internet could not listen on {', '.join(unbound[:6])}{more}.", "WARN")
        else:
            self._notify_ui(
                f"The fake internet did not start ({ready.strip()[:200]}); the sample runs offline.", "WARN"
            )

    async def _trust_ca(self, run, ca):
        """Make the guest trust this run's CA, so programs that use the system's certificates accept the fake
        internet's; the snapshot revert removes it again."""
        sep = "\\" if run.windows else "/"
        guest = f"{run.workdir}{sep}yemu-ca.{'cer' if run.windows else 'pem'}"
        fd, local = tempfile.mkstemp(prefix="yemu-ca-")
        with os.fdopen(fd, "wb") as f:
            f.write(ca["ca_der"] if run.windows else ca["ca_pem"].encode("ascii"))
        try:
            if not await self.vm_manager.inject_file_via_agent(run.guest_os, local, guest):
                raise GuestCommandError("could not copy the CA into the guest")
            if run.windows:
                from yemu.core.windows_guest import q as ps_quote

                out = await run.windows.ps(tls_ca.WINDOWS_TRUST.replace("{ca}", ps_quote(guest)))
            else:
                out = await self.vm_manager.run_command(
                    run.guest_os, tls_ca.LINUX_TRUST.replace("{ca}", q(guest)), timeout=120
                )
        except (GuestCommandError, OSError) as e:
            out = str(e)
        finally:
            os.remove(local)
        if "trusted" in out:
            self._notify_ui("HTTPS is decrypted: the guest trusts a CA made for this run.")
        else:
            self._notify_ui(
                f"The guest didn't take this run's CA ({out.strip()[:120] or 'no store found'}); HTTPS connections "
                "are refused by most programs and logged by name.",
                "WARN",
            )

    async def _decide(self, run, ip, port, program):
        """What to do with a connection to an address no fake DNS answer produced: fake, real or fail."""
        policy = self.config["fakenet"]["unknown_ips"]
        if policy != "ask":
            return "fake" if policy == "answer" else "fail"
        if not self.ask:
            if not run.asked_hint:
                run.asked_hint = True
                self._notify_ui(
                    'Set [fakenet].unknown_ips = "answer" to answer hard-coded addresses, or run the analysis '
                    "from the desktop app to be asked each time."
                )
            return "fail"
        choices = ["fake", *(["real"] if run.relay and relayable(ip) else []), "fail"]
        text = f"{program} is connecting to {ip}:{port}, an address it didn't look up (likely hard-coded)."
        try:
            return await asyncio.wait_for(self.ask({"text": text, "choices": choices}), ASK_TIMEOUT)
        except asyncio.TimeoutError:
            self._notify_ui(f"No answer within {ASK_TIMEOUT} s; {ip}:{port} is left to fail.", "WARN")
            return "fail"

    async def _watch_connections(self, run):
        """While the sample runs, offer each hard-coded address it tries to reach (see _decide)."""
        known, seen, last = fake_ips(self.config["fakenet"]), set(), 0
        while True:
            try:
                found, last = await run.windows.attempts(last)
            except GuestCommandError:
                found = []
            for ip, port, pid, program in found:
                if ip in known or (ip, port) in seen or ip.startswith("127."):
                    continue
                seen.add((ip, port))
                name = program.replace("/", "\\").rsplit("\\", 1)[-1]
                run.attempts.append(
                    {"type": "network", "action": "connect", "path": f"{ip}:{port}", "dst_ip": ip,
                     "dst_port": str(port), "proto": "tcp", "pid": pid, "ppid": "unknown", "process_name": name,
                     "exe_path": program, "cmdline": "", "timestamp": time.time(), "source": "firewall"}
                )  # fmt: skip
                choice = await self._decide(run, ip, port, name)
                if choice == "fail":
                    self._notify_ui(f"{name} tried {ip}:{port}; left to fail (still in the report).")
                    continue
                if choice == "real":
                    run.relay.allow(ip, port)
                await run.windows.open_address(ip, [port], relay=choice == "real")
                how = f"the real internet through {run.relay.shown}" if choice == "real" else "the fake internet"
                self._notify_ui(
                    f"{ip}:{port} is answered by {how} from now on.", "WARN" if choice == "real" else "INFO"
                )
            await asyncio.sleep(2)

    async def _collect_fakenet(self, run):
        local = str(paths.captures_dir() / f"{run.analysis_id}-fakenet.jsonl")
        if not await self.vm_manager.pull_file(
            run.guest_os, run.fakenet_log, local, max_bytes=(self.config["fakenet"]["max_log_mb"] + 1) << 20
        ):
            return
        with open(local, encoding="utf-8", errors="replace") as f:
            rows = fakenet_rows(f)
        for r in rows:
            if r["time"]:
                r["time"] -= run.clock_skew
        run.fakenet_rows = [dict(r) for r in rows]
        events = [("network", r.pop("time", 0), "INFO", {"action": r.pop("kind", "tcp"), **r, "source": "fakenet"})
                  for r in rows]  # fmt: skip
        await self.bus.publish(run.analysis_id, events)
        self._notify_ui(f"Fake internet: {len(rows)} request(s) answered")
