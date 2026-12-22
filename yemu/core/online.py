"""
An internet run around the orchestrator: start the gateway VM and check the exit before the sample's VM is touched,
serve the gateway while the sample runs, and put what went out into the report. Chosen for one run at a time
(`yemu analyze --internet tor`, or the Analyze page), never a saved setting. See internet.py for the rules.
"""

import asyncio
import logging

from yemu.core.internet import ExitProblem, Internet, way_out

START_TIME = 300  # the gateway's boot and the exit check, on top of [analysis].timeout
PORT_TIMEOUT = 60


def extra_time(run):
    return START_TIME if run.internet_exit else 0


def problem(config, backend, exit_name):
    """Why an internet run can't start, or "" (checked before a VM is started)."""
    if not backend.supports_internet:
        return f"internet runs need the QEMU backend, not {backend.name}"
    try:
        way_out(config["internet"], exit_name)
    except ExitProblem as e:
        return str(e)
    return ""


async def start(orch, run):
    """Raises ExitProblem or RuntimeError: without a gateway and a working exit, the sample doesn't run."""
    if not run.internet_exit:
        return
    if why := problem(orch.config, orch.vm_manager, run.internet_exit):
        raise ExitProblem(why)
    way = way_out(orch.config["internet"], run.internet_exit)

    async def ask(where):
        if not orch.ask:
            return False
        text = f"The sample wants to connect to the real {where}. Only web ports are allowed without asking."
        try:
            choice = await asyncio.wait_for(orch.ask({"text": text, "choices": ["real", "fail"]}), PORT_TIMEOUT)
        except asyncio.TimeoutError:
            orch._notify_ui(f"No answer within {PORT_TIMEOUT} s; the connection to {where} is refused.", "WARN")
            return False
        return choice == "real"

    run.gateway = gateway = orch.vm_manager.new_gateway()
    orch.internet = run.internet = net = Internet(
        run.internet_exit, way, 0, gateway.token, orch._notify_ui, ask, orch.config["internet"]["refuse_names"],
        gateway_up=gateway.running,
    )  # fmt: skip
    orch._notify_ui(f"Checking {net.shown} before the sample gets the real internet...")
    await net.check_exit()
    seen = f" (seen as {net.address})" if net.address else ""
    orch._notify_ui(f"{net.shown} works{seen}. Starting the internet gateway VM...")
    await run.gateway.start()
    net.port = run.gateway.port
    run.internet_task = asyncio.create_task(net.run())
    orch._notify_ui(
        f"WARNING: this sample reaches the REAL INTERNET through {net.shown}. Its servers can answer it and see "
        "that it ran.",
        "CRITICAL",
    )


def open_up(run):
    """Right before the sample starts; what the guest itself asked for until now was refused."""
    if run.internet:
        run.internet.open()


async def stop(run):
    """Cuts the sample off and removes the gateway. Safe to call twice, and never raises: it's part of the cleanup."""
    if run.internet_task:
        run.internet_task.cancel()
        await asyncio.gather(run.internet_task, return_exceptions=True)
        run.internet_task = None
    if run.gateway:
        gateway, run.gateway = run.gateway, None
        try:
            await gateway.stop()
        except Exception:  # noqa: BLE001
            logging.getLogger(__name__).exception("The internet gateway didn't stop cleanly")


def events(net):
    """The run's requests as network events, in the shape the report already shows relayed connections and DNS in."""
    out = []
    for r in net.records:
        r = dict(r)
        when, kind = r.pop("time"), r.pop("kind")
        if kind == "dns":
            event = {"action": "dns", "query": r.pop("name"), **r}
        else:
            event = {"action": "relay", **r, "result": "relayed" if r["result"] == "connected" else r["result"]}
        out.append(("network", when, "WARN", {**event, "source": "internet"}))
    return out


async def close(orch, run):
    """The sample's time is up: cut it off before anything is collected, and record what went out."""
    if not run.internet or run.internet_closed:
        return
    run.internet_closed = True
    await stop(run)
    await orch.bus.publish(run.analysis_id, events(run.internet))
    s = run.internet.summary()
    done = sum(r["kind"] == "tcp" and r["result"] == "connected" for r in run.internet.records)
    orch._notify_ui(
        f"Real internet: {done} connection(s) through {s['via']}, {s['bytes_out']} bytes sent, "
        f"{s['bytes_in']} received" + (f"; cut: {s['cut']}" if s["cut"] else "")
    )


def add_findings(findings, run):
    if not run.internet:
        return
    s = run.internet.summary()
    records = s.pop("records")
    s["connections"] = sum(r["kind"] == "tcp" and r["result"] == "connected" for r in records)
    s["refused"] = sum(r["result"].startswith("refused") for r in records)
    findings["internet"] = s
    if s["over_limit"]:
        findings["reasons"].append(
            {"kind": "internet", "text": f"It went over a limit for real internet traffic: {s['cut']}."}
        )
