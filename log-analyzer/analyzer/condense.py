"""Make large logs fit: collapse repeated lines, then split into parts.

Collapsing keeps the first and the last line of every frequent pattern verbatim, in their
original position, and replaces the lines in between with a marker that gives the count.
Every line the model sees is therefore a real log line (so quotes stay checkable), and the
start and end of a burst, which carry its time range, are never lost.
"""
import re

MIN_REPEATS = 5  # a pattern is collapsed only when it occurs at least this often

# Numbers vary between otherwise identical lines (timestamps, ports, pids). Redaction tokens
# are kept as they are, so lines from different sources are not merged.
_VARIABLE = re.compile(r"(?:PRIVATE_IP|PUBLIC_IP|EMAIL|SECRET)_\d+|\d+")


def _pattern(line: str) -> str:
    return _VARIABLE.sub(lambda m: m.group(0) if m.group(0)[0].isalpha() else "#", line)


def condense(text: str, min_repeats: int = MIN_REPEATS) -> tuple[str, int]:
    """Return (condensed_text, number_of_lines_omitted)."""
    lines = text.splitlines()
    positions: dict[str, list[int]] = {}
    for i, line in enumerate(lines):
        if line.strip():
            positions.setdefault(_pattern(line), []).append(i)

    drop: set[int] = set()
    marker_after: dict[int, int] = {}
    for idx in positions.values():
        if len(idx) >= min_repeats:
            middle = idx[1:-1]
            drop.update(middle)
            marker_after[idx[0]] = len(middle)

    out = []
    for i, line in enumerate(lines):
        if i in drop:
            continue
        out.append(line)
        if i in marker_after:
            out.append(
                f"[... {marker_after[i]} more lines like the one above omitted; "
                f"the pattern occurs {marker_after[i] + 2} times in total ...]"
            )
    return "\n".join(out), len(drop)


def split_into_parts(text: str, max_chars: int) -> list[str]:
    """Split on line boundaries into parts of at most max_chars. Overlong lines are cut."""
    parts, current, size = [], [], 0
    for line in text.splitlines():
        line = line[:max_chars]
        if current and size + len(line) + 1 > max_chars:
            parts.append("\n".join(current))
            current, size = [], 0
        current.append(line)
        size += len(line) + 1
    if current:
        parts.append("\n".join(current))
    return parts
