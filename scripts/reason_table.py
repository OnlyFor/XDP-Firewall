"""Read the shared X-macros for source runs, or embed them in standalone tools."""
from pathlib import Path
import re
import sys

scripts = Path(__file__).resolve().parent
header = (scripts.parent / "src/common/reasons.h").read_text(encoding="utf-8")


def rows(table, pattern):
    # Reject unparsed rows: skipping one would shift every subsequent counter ID.
    body = header.split(f"#define {table}(X)", 1)[1].replace("\\\n", " ").splitlines()[0]
    body = re.sub(r"/\*.*?\*/", "", body)
    row = re.compile(r"X\(\s*" + pattern + r"\s*\)")
    if not body.strip() or row.sub("", body).strip():
        raise ValueError(f"Malformed {table} in reasons.h")
    return row.findall(body)


PATHS = dict(rows("XDP_PATH_TABLE", r'(\w+),\s*"([^"]+)"'))
REASONS = {}
BACKGROUND = set()
entries = rows("XDP_REASON_TABLE",
        r'(\w+),\s*(STAT_CAT_\w+),\s*STAT_LAYER_\w+,\s*"(\w+)",\s*(\w+),\s*([01])')
for name, cat, label, path, bg in entries:
    if name in REASONS or path not in PATHS or (bg == "1" and cat != "STAT_CAT_DROP"):
        raise ValueError(f"Invalid reason metadata for {name}")
    REASONS[name] = path
    if bg == "1":
        BACKGROUND.add(label)

CPU_TABLE = PATHS, REASONS

if __name__ == "__main__":
    target = Path(sys.argv[1])
    target.mkdir(parents=True, exist_ok=True)
    for src, dest, data in (
        ("bpf-cpu.sh", "xdpfw-cpu", CPU_TABLE),
        ("xdpfw-report.py", "xdpfw-report", sorted(BACKGROUND)),
    ):
        text = (scripts / src).read_text(encoding="utf-8")
        text, n = re.subn(r"(?m)(?<= = )runpy\.run_path\(.*$", lambda _: repr(data), text)
        if n != 1:
            raise ValueError(f"Missing or ambiguous metadata assignment in {src}")
        out = target / dest
        out.write_text(text, encoding="utf-8")
        out.chmod(0o755)
