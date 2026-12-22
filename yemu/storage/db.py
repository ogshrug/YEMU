import json
import logging
from datetime import datetime, timedelta

import aiosqlite

from yemu import paths

SCHEMA_VERSION = 4

# (version, statements). Never edit a released migration; append a new one.
MIGRATIONS = [
    (
        1,
        [
            """CREATE TABLE IF NOT EXISTS samples (
              id INTEGER PRIMARY KEY,
              sha256 TEXT UNIQUE,
              md5 TEXT,
              filename TEXT,
              file_type TEXT,
              size_bytes INTEGER,
              first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )""",
            """CREATE TABLE IF NOT EXISTS analyses (
              id INTEGER PRIMARY KEY,
              sample_id INTEGER REFERENCES samples(id),
              started_at TIMESTAMP,
              finished_at TIMESTAMP,
              threat_score INTEGER,
              verdict TEXT,
              yara_matches TEXT,
              report_json TEXT
            )""",
            """CREATE TABLE IF NOT EXISTS events (
              id INTEGER PRIMARY KEY,
              analysis_id INTEGER REFERENCES analyses(id),
              event_type TEXT,
              timestamp REAL,
              severity TEXT,
              details TEXT
            )""",
            """CREATE TABLE IF NOT EXISTS iocs (
              id INTEGER PRIMARY KEY,
              analysis_id INTEGER REFERENCES analyses(id),
              ioc_type TEXT,
              value TEXT,
              confidence INTEGER
            )""",
        ],
    ),
    (
        2,
        [
            "ALTER TABLE analyses ADD COLUMN status TEXT",
            "ALTER TABLE analyses ADD COLUMN error TEXT",
            "ALTER TABLE analyses ADD COLUMN guest_os TEXT",
            "ALTER TABLE analyses ADD COLUMN snapshot TEXT",
            "ALTER TABLE analyses ADD COLUMN scoring TEXT",
            "UPDATE analyses SET status = CASE WHEN finished_at IS NULL THEN 'interrupted' ELSE 'completed' END",
            "CREATE INDEX IF NOT EXISTS idx_events_analysis ON events(analysis_id)",
            "CREATE INDEX IF NOT EXISTS idx_analyses_started ON analyses(started_at)",
        ],
    ),
    (
        3,
        [
            # similar samples: the file's TLSH, and what each analysis matched, contacted and dropped
            "ALTER TABLE samples ADD COLUMN tlsh TEXT",
            """CREATE TABLE IF NOT EXISTS features (
              analysis_id INTEGER REFERENCES analyses(id),
              kind TEXT,
              value TEXT,
              UNIQUE (analysis_id, kind, value)
            )""",
            "CREATE INDEX IF NOT EXISTS idx_features_value ON features(kind, value)",
        ],
    ),
    (
        4,
        [
            # search across analyses (yemu/core/search.py): every hash, host, path, key, command line and rule
            """CREATE TABLE IF NOT EXISTS search_terms (
              analysis_id INTEGER REFERENCES analyses(id),
              kind TEXT,
              value TEXT,
              UNIQUE (analysis_id, kind, value)
            )""",
            "CREATE INDEX IF NOT EXISTS idx_search_terms_value ON search_terms(kind, value)",
        ],
    ),
]


def _ts(value):
    # store timestamps as text ourselves: sqlite3's implicit datetime adapter is deprecated
    return str(value) if isinstance(value, datetime) else value


def stale_run_cutoff(analysis_timeout):
    """Runs started before this can't still be live: no analysis outlives its own [analysis].timeout."""
    return datetime.now() - timedelta(seconds=analysis_timeout + 300)


class Database:
    def __init__(self, db_path=None):
        self.db_path = str(db_path or paths.db_path())
        self.conn = None
        self.logger = logging.getLogger(__name__)

    async def connect(self):
        try:
            self.conn = await aiosqlite.connect(self.db_path)
            self.conn.row_factory = aiosqlite.Row
            await self.conn.execute("PRAGMA journal_mode=WAL")  # GUI and CLI can share the DB
            await self.conn.execute("PRAGMA busy_timeout=5000")
            await self._migrate()
        except Exception as e:
            self.logger.error(f"Failed to connect to database: {e}")
            raise

    async def _migrate(self):
        """Apply MIGRATIONS newer than PRAGMA user_version, each in its own transaction."""
        assert self.conn is not None
        version = await self.schema_version()
        for target, statements in MIGRATIONS:
            if target <= version:
                continue
            try:
                for stmt in statements:
                    await self.conn.execute(stmt)
                await self.conn.execute(f"PRAGMA user_version = {target}")
                await self.conn.commit()
                self.logger.info(f"Database migrated to schema v{target}")
            except Exception:
                await self.conn.rollback()
                raise

    async def schema_version(self):
        assert self.conn is not None
        async with self.conn.execute("PRAGMA user_version") as cur:
            return (await cur.fetchone())[0]

    async def add_sample(self, sha256, md5, filename, file_type, size_bytes):
        if not self.conn:
            return None
        try:
            async with self.conn.execute(
                "INSERT OR IGNORE INTO samples (sha256, md5, filename, file_type, size_bytes) VALUES (?, ?, ?, ?, ?)",
                (sha256, md5, filename, file_type, size_bytes),
            ) as cursor:
                await self.conn.commit()
                if cursor.rowcount > 0:
                    return cursor.lastrowid

            async with self.conn.execute("SELECT id FROM samples WHERE sha256 = ?", (sha256,)) as cursor:
                row = await cursor.fetchone()
                return row['id'] if row else None
        except Exception as e:
            self.logger.error(f"Failed to add sample: {e}")
            return None

    async def create_analysis(self, sample_id, started_at, guest_os=None, snapshot=None):
        if not self.conn:
            return None
        try:
            async with self.conn.execute(
                "INSERT INTO analyses (sample_id, started_at, status, guest_os, snapshot) "
                "VALUES (?, ?, 'running', ?, ?)",
                (sample_id, _ts(started_at), guest_os, snapshot),
            ) as cursor:
                await self.conn.commit()
                return cursor.lastrowid
        except Exception as e:
            self.logger.error(f"Failed to create analysis: {e}")
            return None

    async def mark_interrupted(self, started_before):
        """Close runs left 'running' by a YEMU that was killed or closed mid-analysis. Returns the row count."""
        assert self.conn is not None
        # started_at is str(datetime) text (see _ts), which sorts in time order
        async with self.conn.execute(
            "UPDATE analyses SET status = 'interrupted', error = ?, finished_at = ? "
            "WHERE status = 'running' AND started_at < ?",
            ("YEMU stopped before this analysis finished", _ts(datetime.now()), _ts(started_before)),
        ) as cursor:
            await self.conn.commit()
            return cursor.rowcount

    async def update_analysis(
        self,
        analysis_id,
        finished_at=None,
        threat_score=None,
        verdict=None,
        yara_matches=None,
        report_json=None,
        status=None,
        error=None,
        scoring=None,
    ):
        if not self.conn or not analysis_id:
            return
        try:
            fields = {
                "finished_at": _ts(finished_at) if finished_at is not None else None,
                "threat_score": threat_score,
                "verdict": verdict,
                "yara_matches": json.dumps(yara_matches) if yara_matches is not None else None,
                "report_json": json.dumps(report_json) if report_json is not None else None,
                "status": status,
                "error": str(error)[:2000] if error is not None else None,
                "scoring": json.dumps(scoring) if scoring is not None else None,
            }
            updates = {k: v for k, v in fields.items() if v is not None}
            if not updates:
                return
            query = "UPDATE analyses SET " + ", ".join(f"{k} = ?" for k in updates) + " WHERE id = ?"
            await self.conn.execute(query, (*updates.values(), analysis_id))
            await self.conn.commit()
        except Exception as e:
            self.logger.error(f"Failed to update analysis: {e}")

    async def delete_analysis(self, analysis_id):
        """Deletes an analysis with everything recorded for it, and its sample when no other analysis has it."""
        assert self.conn is not None
        n = int(analysis_id)
        related = "".join(
            f"DELETE FROM {table} WHERE analysis_id = {n};" for table in ("events", "iocs", "features", "search_terms")
        )
        try:
            # one script, so another coroutine's commit can't land in the middle of it
            await self.conn.executescript(
                f"BEGIN; {related} "
                f"DELETE FROM samples WHERE id = (SELECT sample_id FROM analyses WHERE id = {n}) AND NOT EXISTS "
                f"(SELECT 1 FROM analyses WHERE sample_id = samples.id AND id != {n}); "
                f"DELETE FROM analyses WHERE id = {n}; COMMIT;"
            )
        except Exception:
            await self.conn.rollback()
            raise

    async def add_event(self, analysis_id, event_type, timestamp, severity, details):
        await self.add_events(analysis_id, [(event_type, timestamp, severity, details)])

    async def add_events(self, analysis_id, rows):
        """Bulk insert [(event_type, timestamp, severity, details), ...] in one transaction."""
        if not self.conn or not analysis_id or not rows:
            return
        try:
            await self.conn.executemany(
                "INSERT INTO events (analysis_id, event_type, timestamp, severity, details) VALUES (?, ?, ?, ?, ?)",
                [(analysis_id, t, ts, sev, json.dumps(d)) for t, ts, sev, d in rows],
            )
            await self.conn.commit()
        except Exception as e:
            self.logger.error(f"Failed to add events: {e}")

    async def get_recent_analyses(self, limit=50):
        if not self.conn:
            return []
        try:
            async with self.conn.execute(
                """
                SELECT a.id, s.filename, a.started_at, a.verdict, a.threat_score, a.status
                FROM analyses a
                JOIN samples s ON a.sample_id = s.id
                ORDER BY a.started_at DESC
                LIMIT ?
            """,
                (limit,),
            ) as cursor:
                rows = await cursor.fetchall()
                return [dict(row) for row in rows]
        except Exception as e:
            self.logger.error(f"Failed to get recent analyses: {e}")
            return []

    async def get_analysis_details(self, analysis_id):
        if not self.conn or not analysis_id:
            return None
        try:
            async with self.conn.execute(
                """
                SELECT a.*, s.filename, s.sha256, s.md5, s.size_bytes, s.file_type, s.tlsh
                FROM analyses a
                JOIN samples s ON a.sample_id = s.id
                WHERE a.id = ?
            """,
                (analysis_id,),
            ) as cursor:
                row = await cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            self.logger.error(f"Failed to get analysis details: {e}")
            return None

    async def get_analysis_events(self, analysis_id):
        if not self.conn or not analysis_id:
            return []
        try:
            async with self.conn.execute(
                """
                SELECT * FROM events WHERE analysis_id = ? ORDER BY timestamp ASC, id ASC
            """,
                (analysis_id,),
            ) as cursor:
                rows = await cursor.fetchall()
                return [dict(row) for row in rows]
        except Exception as e:
            self.logger.error(f"Failed to get analysis events: {e}")
            return []

    # ------------------------------------------------------------------ similar samples
    async def _rows(self, sql, params=()):
        if not self.conn:
            return []
        try:
            async with self.conn.execute(sql, params) as cursor:
                return [tuple(r) for r in await cursor.fetchall()]
        except Exception as e:
            self.logger.error(f"Similarity query failed: {e}")
            return []

    async def set_tlsh(self, sha256, tlsh):
        if self.conn and tlsh:
            await self.conn.execute("UPDATE samples SET tlsh = ? WHERE sha256 = ?", (tlsh, sha256))
            await self.conn.commit()

    async def set_features(self, analysis_id, features):
        if not self.conn:
            return
        await self.conn.execute("DELETE FROM features WHERE analysis_id = ?", (analysis_id,))
        await self.conn.executemany(
            "INSERT OR IGNORE INTO features (analysis_id, kind, value) VALUES (?, ?, ?)",
            [(analysis_id, k, v) for k, v in features],
        )
        await self.conn.commit()

    async def get_features(self, analysis_id):
        return await self._rows("SELECT kind, value FROM features WHERE analysis_id = ?", (analysis_id,))

    async def unindexed_analyses(self):
        rows = await self._rows(
            "SELECT a.id FROM analyses a WHERE a.finished_at IS NOT NULL "
            "AND NOT EXISTS (SELECT 1 FROM features f WHERE f.analysis_id = a.id)"
        )
        return [r[0] for r in rows]

    async def indexed_count(self):
        rows = await self._rows("SELECT COUNT(DISTINCT analysis_id) FROM features")
        return rows[0][0] if rows else 0

    async def _with_features(self, features, select, tail="", params=()):
        """Runs select over the features table joined with the given (kind, value) pairs, in chunks."""
        pairs, out = sorted(features), []
        for i in range(0, len(pairs), 400):  # SQLite caps the number of bound parameters
            chunk = pairs[i : i + 400]
            values = ",".join("(?, ?)" for _ in chunk)
            flat = [x for pair in chunk for x in pair]
            out += await self._rows(
                f"WITH wanted(kind, value) AS (VALUES {values}) {select} "
                f"FROM features f JOIN wanted w ON f.kind = w.kind AND f.value = w.value {tail}",
                (*flat, *params),
            )
        return out

    async def feature_counts(self, features):
        """[(kind, value, how many analyses have it)]"""
        if not features:
            return []
        return await self._with_features(
            features, "SELECT f.kind, f.value, COUNT(DISTINCT f.analysis_id)", "GROUP BY f.kind, f.value"
        )

    async def analyses_sharing(self, features, exclude_id):
        """[(analysis_id, kind, value)] of other analyses with any of the features."""
        if not features:
            return []
        return await self._with_features(
            features, "SELECT f.analysis_id, f.kind, f.value", "WHERE f.analysis_id != ?", (exclude_id,)
        )

    async def analyses_with_tlsh(self, exclude_id):
        """[(analysis_id, tlsh)] of other analyses of samples with a TLSH (the latest analysis of each sample)."""
        return await self._rows(
            "SELECT MAX(a.id), s.tlsh FROM analyses a JOIN samples s ON a.sample_id = s.id "
            "WHERE s.tlsh IS NOT NULL AND a.id != ? AND a.finished_at IS NOT NULL "
            "AND s.id != (SELECT sample_id FROM analyses WHERE id = ?) GROUP BY s.id",
            (exclude_id, exclude_id),
        )

    async def analyses_of_sample(self, sha256, exclude_id):
        """[(analysis_id, started_at)] of other finished analyses of the same file."""
        return await self._rows(
            "SELECT a.id, a.started_at FROM analyses a JOIN samples s ON a.sample_id = s.id "
            "WHERE s.sha256 = ? AND a.id != ? AND a.finished_at IS NOT NULL",
            (sha256, exclude_id),
        )

    # ------------------------------------------------------------------ search
    async def set_search_terms(self, analysis_id, terms):
        if not self.conn:
            return
        await self.conn.execute("DELETE FROM search_terms WHERE analysis_id = ?", (analysis_id,))
        await self.conn.executemany(
            "INSERT OR IGNORE INTO search_terms (analysis_id, kind, value) VALUES (?, ?, ?)",
            [(analysis_id, k, v) for k, v in terms],
        )
        await self.conn.commit()

    async def unsearchable_analyses(self):
        rows = await self._rows(
            "SELECT a.id FROM analyses a WHERE a.finished_at IS NOT NULL "
            "AND NOT EXISTS (SELECT 1 FROM search_terms t WHERE t.analysis_id = a.id)"
        )
        return [r[0] for r in rows]

    async def search_rows(self, sql, params):
        """[(analysis_id, kind, value)] of a search.parse clause (a SELECT over search_terms)."""
        return await self._rows(sql, params)

    async def analyses_by_id(self, ids):
        out = []
        for i in range(0, len(ids), 400):
            chunk = list(ids[i : i + 400])
            rows = await self._rows(
                "SELECT a.id, s.filename, a.started_at, a.verdict, a.threat_score, a.status FROM analyses a "
                f"JOIN samples s ON a.sample_id = s.id WHERE a.id IN ({','.join('?' for _ in chunk)})",
                chunk,
            )
            keys = ("id", "filename", "started_at", "verdict", "threat_score", "status")
            out += [dict(zip(keys, r, strict=True)) for r in rows]
        return out

    async def close(self):
        if self.conn:
            try:
                await self.conn.close()
            except Exception as e:
                self.logger.error(f"Failed to close database: {e}")
