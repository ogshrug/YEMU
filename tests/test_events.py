import json

import pytest

from yemu.core import events


@pytest.mark.asyncio
async def test_events_are_numbered_per_analysis_and_reach_every_subscriber():
    bus = events.EventBus()
    seen, stored = [], []

    async def writer(batch):
        stored.extend(batch)

    def broken(batch):
        raise RuntimeError("a broken subscriber")

    bus.subscribe(broken)
    bus.subscribe(seen.extend)
    stop = bus.subscribe(writer)
    first = await bus.publish(1, [("process", 0.5, "INFO", {"pid": 1}), ("registry", 1, "INFO", {"key": "k"})])
    await bus.publish(2, [("network", 0, "INFO", {})])
    await bus.publish(1, [("error", 0, "CRITICAL", {"error": "x"})])
    assert [(e.analysis_id, e.seq) for e in seen] == [(1, 1), (1, 2), (2, 1), (1, 3)]
    assert [e.kind for e in seen] == ["process", "registry", "network", "other"]
    assert first[0].row == ("process", 0.5, "INFO", {"pid": 1})  # the row shape the database has always stored
    assert stored == seen
    stop()
    await bus.publish(1, [("file", 0, "INFO", {})])
    assert len(stored) == 4 and len(seen) == 5
    assert await bus.publish(1, []) == []


@pytest.mark.asyncio
async def test_stages_reach_the_progress_log_but_not_the_database():
    class DB:
        rows: list = []

        async def add_events(self, analysis_id, rows):
            self.rows.append((analysis_id, rows))

    db, shown = DB(), []

    def ui(message, severity):
        shown.append((message, severity))
        raise BrokenPipeError  # a closed pipe never stops the run

    bus = events.for_run(db, ui)
    bus.publish_nowait(7, [("stage", 0, "WARN", {"msg": "Collecting"})])  # no loop needed for plain subscribers
    await bus.publish(7, [("stage", 0, "INFO", {"msg": "Scoring"}), ("yara", 0, "WARN", {"rule": "R"})])
    await bus.publish(None, [("file", 0, "INFO", {})])  # before the analysis record exists: nowhere to store it
    assert shown == [("Collecting", "WARN"), ("Scoring", "INFO")]
    assert db.rows == [(7, [("yara", 0, "WARN", {"rule": "R"})])]


@pytest.mark.asyncio
async def test_a_mock_run_publishes_its_events_while_it_runs(tmp_path):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    live, finished = [], False

    def subscriber(batch):
        live.extend((e, finished) for e in batch)

    try:
        orch = Orchestrator(db, vm_manager=MockVMManager(), subscribers=[subscriber])
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu")
        finished = True
        stored = await db.get_analysis_events(aid)
    finally:
        await db.close()
    kinds = {e.kind for e, _ in live}
    assert {"stage", "process", "file"} <= kinds, kinds
    assert all(not after for _, after in live)  # every event arrived before run_analysis returned
    seqs = [e.seq for e, _ in live if e.analysis_id == aid]
    assert seqs == list(range(1, len(seqs) + 1))
    # the database holds exactly the published events, stages and screenshots aside
    published = [e for e, _ in live if e.analysis_id == aid and e.type not in events.NOT_STORED]
    published.sort(key=lambda e: (e.timestamp, e.seq))  # the database's order: by time, then as inserted
    assert len(stored) == len(published)
    assert [s["event_type"] for s in stored] == [e.type for e in published]
    first = stored[0]["details"]
    assert (json.loads(first) if isinstance(first, str) else first) == published[0].data
