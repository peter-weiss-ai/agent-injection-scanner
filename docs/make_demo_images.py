"""Draw the demo images in docs/images/ from the scanner's own output. Standard library only.

    python3 docs/make_demo_images.py           # rewrite the images
    python3 docs/make_demo_images.py --check   # exit 1 if any image is out of date

- scan-files.svg:     `injscan scan-files` on the packed fake home folder in tests/fixtures/home.json
- audit-settings.svg: `injscan audit-settings` on the same folder
- results.svg:        the totals of docs/EVALUATION.md (itself checked by tests/test_cli.py)
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"
SANS = "-apple-system, Segoe UI, Helvetica, Arial, sans-serif"
MONO = "SFMono-Regular, Menlo, Consolas, Liberation Mono, monospace"
INK, MUTED, LINE, BG = "#1f2328", "#59636e", "#d0d7de", "#ffffff"
TERM_BG, TERM_INK, TERM_DIM, RED, AMBER, GREEN = "#0d1117", "#e6edf3", "#8b949e", "#ff7b72", "#d29922", "#3fb950"
COLS = 104


def run(command):
    env = dict(os.environ, PYTHONHASHSEED="0", NO_COLOR="1")
    p = subprocess.run([sys.executable, "-m", "injscan", command, "--home", "tests/fixtures/home.json"],
                       cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=120)
    return p.stdout.rstrip("\n").splitlines()


def wrap(line, cols=COLS):
    """Wrap a long line at spaces, keeping its indentation and indenting continuations by two more."""
    if len(line) <= cols:
        return [line]
    lead = line[: len(line) - len(line.lstrip(" "))]
    out, cur = [], lead
    for word in line.lstrip(" ").split(" "):
        if cur.strip() and len(cur) + 1 + len(word) > cols:
            out.append(cur)
            cur = lead + "  " + word
        else:
            cur = cur + word if not cur.strip() else cur + " " + word
    return out + [cur]


def color(line):
    s = line.strip()
    if s.startswith(("Alerts", "Exit code")):
        return RED
    if s.startswith("Notices"):
        return AMBER
    if s.startswith(("injscan ", "Coverage")):
        return TERM_INK
    if s.startswith(("where:", "rules:", "session:", "source:", "Quoted text", "files:", "settings:")):
        return TERM_DIM
    return TERM_INK


def terminal_svg(command, label):
    raw = ["$ python3 -m injscan {} --home tests/fixtures/home.json".format(command), ""] + run(command)
    lines = [(w, color(l) if i else GREEN) for i, l in enumerate(raw) for w in wrap(l)]
    lh, top = 19, 46
    width, height = 9 + COLS * 7.9 + 28, top + lh * len(lines) + 18
    body = ['<rect width="100%" height="100%" rx="10" fill="{}"/>'.format(TERM_BG)]
    for k, c in enumerate(("#ff5f57", "#febc2e", "#28c840")):
        body.append('<circle cx="{}" cy="20" r="6" fill="{}"/>'.format(22 + 20 * k, c))
    for i, (text, fill) in enumerate(lines):
        body.append('<text x="22" y="{}" fill="{}" xml:space="preserve">{}</text>'.format(top + lh * i, fill, escape(text)))
    return svg(width, height, body, label, MONO, 13)


def results_svg():
    text = (ROOT / "docs" / "EVALUATION.md").read_text(encoding="utf-8")
    total = re.search(r"\| \| \*\*total\*\* \| \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|", text)
    attacks, matched, alerted, near, fired, false_alerts = (int(x) for x in total.groups())
    docs = re.search(r"holds (\d+) longer benign documents", text)
    n_docs = int(docs.group(1))
    doc_alerts = int(re.search(r"Result: (\d+) alert\(s\)", text).group(1))
    langs = re.search(r"include (\d+) languages besides English", text)
    cards = [("{} of {}".format(matched, attacks), "attack samples caught by their rule",
              "12 rules{}".format(", samples in {} languages".format(int(langs.group(1)) + 1) if langs else ""), GREEN),
             ("{} of {}".format(fired, near), "look-alike texts set a rule off",
              "benign near-misses beside each rule", GREEN),
             ("{} of {}".format(doc_alerts, n_docs), "ordinary agent files alerted",
              "a README, instructions, a skill, configs", GREEN)]
    width, height = 1000, 236
    body = ['<rect width="100%" height="100%" rx="10" fill="{}" stroke="{}"/>'.format(BG, LINE),
            '<text x="28" y="38" font-size="15" font-weight="600" fill="{}">Regression set</text>'.format(INK),
            '<text x="150" y="38" font-size="13" fill="{}">written with the rules, so it shows they still fire and stay quiet; '
            'it is not a detection rate</text>'.format(MUTED)]
    for k, (big, what, sub, c) in enumerate(cards):
        x = 28 + k * 320
        body.append('<rect x="{}" y="60" width="296" height="150" rx="8" fill="#f6f8fa" stroke="{}"/>'.format(x, LINE))
        body.append('<text x="{}" y="112" font-size="34" font-weight="700" fill="{}">{}</text>'.format(x + 20, "#1a7f37", escape(big)))
        body.append('<text x="{}" y="144" font-size="14" font-weight="600" fill="{}">{}</text>'.format(x + 20, INK, escape(what)))
        body.append('<text x="{}" y="168" font-size="12" fill="{}">{}</text>'.format(x + 20, MUTED, escape(sub)))
    body.append('<text x="28" y="228" font-size="11" fill="{}">{} of the {} attack samples are reported on their own: '
                'a weak rule alone is counted but not reported, by design. Source: docs/EVALUATION.md</text>'.format(MUTED, alerted, attacks))
    return svg(width, height + 6, body, "Regression set results", SANS, 13)


def svg(width, height, body, label, font, size):
    return "\n".join(['<svg xmlns="http://www.w3.org/2000/svg" width="{0:.0f}" height="{1:.0f}" viewBox="0 0 {0:.0f} {1:.0f}" '
                      'font-family="{2}" font-size="{3}" role="img" aria-label="{4}">'.format(width, height, font, size, escape(label))]
                     + body + ["</svg>"]) + "\n"


IMAGES = {"scan-files.svg": lambda: terminal_svg("scan-files", "injscan scan-files on a fake home folder"),
          "audit-settings.svg": lambda: terminal_svg("audit-settings", "injscan audit-settings on a fake home folder"),
          "results.svg": results_svg}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if any image is out of date")
    a = ap.parse_args(argv)
    stale = []
    for name, make in IMAGES.items():
        text, path = make(), OUT / name
        if a.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(name)
        else:
            OUT.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print("wrote", path.relative_to(ROOT))
    if stale:
        print("out of date: " + ", ".join(stale) + " (run python3 docs/make_demo_images.py)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
