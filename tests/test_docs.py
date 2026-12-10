import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CELL_SPLIT = re.compile(r"(?<!\\)\|")  # \| inside a cell is a literal pipe


def _tables(text):
    table = []
    for line in text.splitlines() + [""]:
        if line.startswith("|"):
            table.append(line)
        elif table:
            yield table
            table = []


@pytest.mark.parametrize("doc", ["README.md", "ROADMAP.md", "docs/threat-model.md", "CONTRIBUTING.md"])
def test_markdown_tables_are_intact(doc):
    # an editor or sync tool once flattened the README's tables; catch that before it's merged
    path = ROOT / doc
    if not path.exists():
        pytest.skip(doc)
    for table in _tables(path.read_text(encoding="utf-8")):
        assert len(table) >= 2 and re.fullmatch(r"\|(\s*:?-+:?\s*\|)+", table[1].strip()), table[:2]
        widths = {len(CELL_SPLIT.split(row.strip())) for row in table}
        assert len(widths) == 1, f"{doc}: rows with different column counts near {table[0][:60]!r}"
