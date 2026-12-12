import json
from pathlib import Path

import pytest

from yemu.core import process_graph

CORPUS = Path(__file__).parent / "corpus"


def dropper():
    return json.loads((CORPUS / "mal-dropper.json").read_text(encoding="utf-8"))["events"]


def test_the_dropper_case_draws_the_whole_chain():
    g = process_graph.build(dropper())
    edges = {(e["src"], e["dst"], e["kind"]) for e in g["edges"]}
    # the script starts curl, curl fetches stage 2 and writes it, stage 2 runs and starts its own child
    assert (
        process_graph.chain(g, "p:1523", "p:1529")
        and {
            ("p:1523", "p:1524", "spawn"),
            ("p:1524", "h:203.0.113.1:80", "connect"),
            ("p:1524", "f:/tmp/.stage2", "drop"),
            ("f:/tmp/.stage2", "p:1527", "ran"),
            ("p:1527", "p:1529", "spawn"),
            ("p:1523", "f:/home/analyst/.config/autostart/updater.desktop", "drop"),
        }
        <= edges
    )
    assert process_graph.chain(g, "p:1524", "p:1529") == ["p:1524", "f:/tmp/.stage2", "p:1527", "p:1529"]
    labels = {n["id"]: n["label"] for n in g["nodes"]}
    assert labels["p:1527"] == ".stage2 (1527)" and labels["f:/tmp/.stage2"] == ".stage2"
    # every node is on an edge: curl's resolver child (only a local DNS lookup) and the disk diff aren't drawn
    linked = {e["src"] for e in g["edges"]} | {e["dst"] for e in g["edges"]}
    assert set(labels) == linked and "p:1525" not in labels
    placed = {nid: (col, row) for nid, col, row in process_graph.layout(g)}
    assert len(placed) == len(g["nodes"]) and len({r for _, r in placed.values()}) == len(placed)  # a row each
    # the chain steps down and right
    steps = [placed[n] for n in ("p:1523", "p:1524", "f:/tmp/.stage2", "p:1527", "p:1529")]
    assert all(a[0] < b[0] and a[1] < b[1] for a, b in zip(steps, steps[1:], strict=False))


def test_injection_and_the_node_limit(monkeypatch):
    events = [
        {"type": "process", "action": "execute", "pid": "10", "ppid": "1", "process_name": "a.exe"},
        {"type": "process", "action": "inject", "pid": "10", "process_name": "a.exe", "target_pid": "20",
         "path": "C:\\Windows\\explorer.exe"},
    ]  # fmt: skip
    g = process_graph.build(events)
    assert {"src": "p:10", "dst": "p:20", "kind": "inject"} in g["edges"]
    assert {n["id"]: n["label"] for n in g["nodes"]}["p:20"] == "explorer.exe (20)"
    monkeypatch.setattr(process_graph, "MAX_NODES", 5)
    many = [{"type": "process", "action": "fork", "pid": "1", "child_pid": str(i)} for i in range(2, 12)]
    g = process_graph.build(many)
    assert len(g["nodes"]) == 5 and g["truncated"] == 6


def test_the_report_page_draws_the_graph_and_a_click_filters_the_events(tmp_path):
    pytest.importorskip("PySide6.QtWidgets")
    import asyncio

    from PySide6 import QtWidgets

    from yemu import config as yemu_config
    from yemu.gui.app import create_window

    from .test_gui import pump, qapp  # noqa: F401

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    cfg = yemu_config.load()
    cfg["vm"].update(backend="mock", default_vm="mock-ubuntu")
    yemu_config.save(cfg)
    ctx, win = create_window(app)
    try:
        assert pump(app, lambda: ctx.db_ready)

        async def store():
            sample = await ctx.db.add_sample("a" * 64, "b" * 32, "mal-dropper.sh", "text", 10)
            aid = await ctx.db.create_analysis(sample, "2026-12-13T00:00:00")
            hostile = {"type": "process", "action": "execute", "pid": "1530", "ppid": "1523",
                       "process_name": "<b>x</b>\x1b", "cmdline": "<script>"}  # fmt: skip
            rows = [(e.get("type", "process"), i, "INFO", e) for i, e in enumerate([*dropper(), hostile])]
            await ctx.db.add_events(aid, rows)
            await ctx.db.update_analysis(aid, finished_at="2026-12-13T00:01:00", threat_score=90, verdict="malicious")
            return aid

        aid = asyncio.run_coroutine_threadsafe(store(), ctx.runner.loop).result(30)
        win.open_report(aid)
        report = win.pages["report"]
        assert pump(app, lambda: report.report is not None and report.graph.nodes)
        view = report.graph
        assert {"p:1523", "p:1524", "f:/tmp/.stage2", "p:1527", "p:1529", "h:203.0.113.1:80"} <= set(view.nodes)
        texts = [c.text() for n in view.nodes.values() for c in n.childItems() if hasattr(c, "text")]
        assert "<b>x</b>  (1530)" in texts  # plain text, the escape character made a space
        drawn = [i for i in view.scene().items() if getattr(i, "kind", None)]
        assert len(drawn) == len(view.graph["edges"])
        view.click("p:1527")
        assert report.tabs.currentWidget() is report.b_view.parentWidget()
        assert report.b_pid.isVisible() or report.b_pid.text() == "PID 1527 only"
        shown = {report.b_proxy.index(r, 2).data() for r in range(report.b_proxy.rowCount())}
        assert shown == {"1527"}
        view.click("f:/tmp/.stage2")
        assert report.b_search.text() == "/tmp/.stage2" and report.b_proxy.pid == ""
    finally:
        ctx.shutdown()
        win.deleteLater()
        app.processEvents()
