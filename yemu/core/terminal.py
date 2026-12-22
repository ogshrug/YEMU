"""
Command-line output carries strings a sample chose (file names, command lines, URLs). Written to a terminal as they
are, control characters in them could move the cursor, rewrite earlier lines, change the window's title or fill the
clipboard, so they're shown as \\x1b and the like.
"""

import re
import sys

# C0 and C1 controls except tab and newline, and the characters that change the direction text is drawn in
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _visible(match):
    code = ord(match.group())
    return f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}"


def clean(text):
    # YEMU's own progress lines start with \r; anywhere else it's from the data
    head = "\r" if text.startswith("\r") else ""
    return head + _CONTROL.sub(_visible, text[len(head) :])


class _Clean:
    """A terminal stream that writes control characters visibly."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, text):
        self._stream.write(clean(text))
        return len(text)

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def __getattr__(self, name):
        return getattr(self._stream, name)


def protect():
    """Wraps stdout and stderr where they are terminals; a pipe or a file gets the text as it is. A character the
    console's encoding doesn't have is escaped instead of ending the command."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is None or isinstance(stream, _Clean):
            continue
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
        if stream.isatty():
            setattr(sys, name, _Clean(stream))
