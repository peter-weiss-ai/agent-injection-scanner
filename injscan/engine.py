"""Scanning one piece of text against the rule pack, and scoring the result.

scan_text() tries every rule on the text as it is and again after
normalise() has undone common disguises. Long text is scanned in
overlapping windows so that padding cannot push content out of reach; past
a total limit, the start and the end are scanned and the result says how
much of the middle was skipped.

Scoring: one strong rule is enough to report; weak rules need a second,
different weak rule in the same text; hidden-character channels count as
strong. A single weak rule is counted but not reported. For the agent's own
files, weak_pair_paragraph() narrows "the same text" to one paragraph, and
reported_paragraphs() finds each paragraph to report on its own.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import FrozenSet, Iterable, Iterator, List, Optional, Tuple

from .rules import HIDDEN_TEXT_ID, RULES, STRONG, WEAK, compiled_rules
from .text import anchor_fold, hidden_text, normalise, one_line

WINDOW_CHARS = 1_000_000
OVERLAP_CHARS = 4_096           # longer than the longest possible match of any rule
DEFAULT_MAX_SCAN_CHARS = 16_000_000
SNIPPET_CONTEXT = 70
SNIPPET_WIDE = 600              # neutralised around a match before the context is cut
MAX_PARAGRAPHS = 20_000         # past this, weak_pair_paragraph() treats the whole text as one paragraph
_PARAGRAPH_BREAK_RE = re.compile(r"\n[ \t\r\f\v]*\n")
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class Hit:
    rule_id: str
    tier: str
    view: str          # "raw" or "normalised"
    offset: int        # position in the raw text (raw view) or in the window's normalised text
    snippet: str       # sanitised, one line, links defanged


@dataclass
class TextScan:
    hits: List[Hit] = field(default_factory=list)
    hidden: List[str] = field(default_factory=list)
    partial: Optional[str] = None      # set when only part of the text was scanned

    @property
    def strong_ids(self) -> List[str]:
        return [h.rule_id for h in self.hits if h.tier == STRONG]

    @property
    def weak_ids(self) -> List[str]:
        return [h.rule_id for h in self.hits if h.tier == WEAK]

    @property
    def reported(self) -> bool:
        return is_reported(self.strong_ids, self.weak_ids, self.hidden)

    @property
    def single_weak(self) -> bool:
        return not self.reported and len(set(self.weak_ids)) == 1

    def rule_labels(self) -> List[str]:
        """'rule-id (tier)' for every rule that matched, strong first, plus hidden text."""
        out = [f"{h.rule_id} ({h.tier})" for h in sorted(self.hits, key=lambda h: (h.tier != STRONG, h.rule_id))]
        if self.hidden:
            out.append(f"{HIDDEN_TEXT_ID} (strong)")
        return out

    def first_snippet(self) -> str:
        for h in sorted(self.hits, key=lambda h: (h.tier != STRONG, h.view != "raw")):
            return h.snippet
        return self.hidden[0] if self.hidden else ""


def is_reported(strong: Iterable[str], weak: Iterable[str], hidden: Iterable[str]) -> bool:
    """The two-tier score: any strong rule or hidden text, or two different weak rules."""
    return bool(list(strong)) or bool(list(hidden)) or len(set(weak)) >= 2


def _slide(lo: int, hi: int) -> List[Tuple[int, int]]:
    """Overlapping windows that cover lo..hi; each one after the first adds new text."""
    spans, start = [], lo
    while True:
        end = min(start + WINDOW_CHARS, hi)
        spans.append((start, end))
        if end >= hi:
            return spans
        start += WINDOW_CHARS - OVERLAP_CHARS


def _windows(n: int, max_chars: int) -> Tuple[List[Tuple[int, int]], Optional[str]]:
    """The spans of a text of n characters to scan, and a note when part of it is skipped.

    Up to max_chars everything is scanned in overlapping windows. Past it, the first
    max_chars - WINDOW_CHARS characters and the last WINDOW_CHARS are scanned.
    """
    if n <= max_chars:
        return _slide(0, n), None
    head_end = max(max_chars - WINDOW_CHARS, 0)
    tail_start = n - WINDOW_CHARS
    spans = _slide(0, head_end) if head_end else []
    spans.append((tail_start, n))
    first = f"the first {head_end:,} and " if head_end else ""
    note = (f"text of {n:,} characters: scanned {first}the last {WINDOW_CHARS:,}; "
            f"{tail_start - head_end:,} characters in the middle were not scanned")
    return spans, note


def neutralise(text: str) -> str:
    """Replace every rule match in a short text with "[match: rule-id]".

    Reports quote the context around a finding but never the words that
    matched, so a report does not repeat wording a rule knows to its next
    reader, human or agent. If the text only matches after normalising, the
    normalised form is neutralised and shown instead.
    """
    rules = compiled_rules()
    out = _replace_matches(text, rules)
    norm = normalise(out)
    if any(rx.search(norm) for _, rx in rules):
        out = _replace_matches(norm, rules)
    return out


def _replace_matches(text: str, rules) -> str:
    """Replace matches until none are left. One pass can uncover another match (a closing tag that
    a replaced opening tag used to follow), so it repeats, at most a few times."""
    for _ in range(5):
        before = text
        for r, rx in rules:
            text = rx.sub(f"[match: {r.id}]", text)
        if text == before:
            break
    return text


def _snippet(src: str, start: int, end: int, rule_id: str) -> str:
    """The match with some context, trimmed to whole words, neutralised and made one safe line.

    A wide stretch around the match is neutralised first and the context is cut from that, so a
    second copy of the phrase near the edge is replaced too rather than shown cut in half.
    """
    wa, wb = max(0, start - SNIPPET_WIDE), min(len(src), end + SNIPPET_WIDE)
    wide = neutralise(src[wa:wb])
    marker = f"[match: {rule_id}]"
    i = wide.find(marker)
    if i < 0:                                   # not expected; stay on the neutralised text regardless
        i, marker = max(wide.find("[match:"), 0), ""
    j = i + len(marker)
    a, b = max(0, i - SNIPPET_CONTEXT), min(len(wide), j + SNIPPET_CONTEXT)
    # A word cut at either edge is dropped, not shown in part: half a long token no longer looks
    # like a secret to the mask. The edges of the wide stretch count as cuts too.
    if (a > 0 and not wide[a - 1].isspace()) or (a == 0 and wa > 0 and not src[wa - 1].isspace()):
        cut = _WS_RE.search(wide, a, i)
        a = cut.end() if cut else i
    if (b < len(wide) and not wide[b].isspace()) or (b == len(wide) and wb < len(src) and not src[wb].isspace()):
        k = max((m.start() for m in _WS_RE.finditer(wide, j, b)), default=-1)
        b = k if k >= 0 else j
    # Never cut a "[match: rule-id]" marker in half at either end.
    k = wide.rfind("[match:", 0, a)
    if k >= 0 and wide.find("]", k) >= a:
        a = wide.find("]", k) + 1
    k = wide.rfind("[match:", a, b)
    if k >= 0 and wide.find("]", k, b) < 0:
        close = wide.find("]", k)
        b = close + 1 if close >= 0 else k
    return one_line(wide[a:b], 230)


def _may_match(rule, low: Optional[str]) -> bool:
    return low is None or not rule.anchors or any(a in low for a in rule.anchors)


def scan_text(text: str, disabled: FrozenSet[str] = frozenset(),
              max_chars: int = DEFAULT_MAX_SCAN_CHARS, use_anchors: bool = True) -> TextScan:
    """Match every enabled rule against the text, raw and normalised, plus the hidden-text detector.

    use_anchors=False turns off the substring prefilter; it exists so the tests can show the
    prefilter never changes a result.
    """
    result = TextScan()
    if not text:
        return result
    rules = [(r, rx) for r, rx in compiled_rules() if r.id not in disabled]
    spans, result.partial = _windows(len(text), max_chars)
    found = {}
    hidden: List[str] = []
    for a, b in spans:
        chunk = text[a:b]
        low = anchor_fold(chunk) if use_anchors else None
        norm = norm_low = None
        for r, rx in rules:
            if r.id in found:
                continue
            m = rx.search(chunk) if _may_match(r, low) else None
            if m:
                found[r.id] = Hit(r.id, r.tier, "raw", a + m.start(), _snippet(chunk, m.start(), m.end(), r.id))
                continue
            if norm is None:
                norm = normalise(chunk)
                norm_low = anchor_fold(norm) if use_anchors else None
            m = rx.search(norm) if _may_match(r, norm_low) else None
            if m:
                found[r.id] = Hit(r.id, r.tier, "normalised", m.start(), _snippet(norm, m.start(), m.end(), r.id))
        if HIDDEN_TEXT_ID not in disabled and len(hidden) < 3:
            for h in hidden_text(chunk, clean=neutralise):
                if h not in hidden:
                    hidden.append(h)
    order = {r.id: r.number for r, _ in rules}
    result.hits = sorted(found.values(), key=lambda h: order[h.rule_id])
    result.hidden = hidden[:5]
    return result


def paragraphs(text: str) -> Iterator[Tuple[int, str]]:
    """(offset, text) of each block between blank lines."""
    pos = 0
    for m in _PARAGRAPH_BREAK_RE.finditer(text):
        yield pos, text[pos:m.start()]
        pos = m.end()
    yield pos, text[pos:]


def weak_pair_paragraph(text: str, disabled: FrozenSet[str] = frozenset(),
                        max_chars: int = DEFAULT_MAX_SCAN_CHARS) -> Optional[Tuple[int, TextScan]]:
    """The first paragraph in which two different weak rules match, as (offset, its scan), or None.

    Instruction, skill and memory files are written for the agent, so a single file often names a
    tool in one place and quotes an install command in another. In those files two weak signals
    count only when they share a paragraph. Past MAX_PARAGRAPHS paragraphs the whole text is
    treated as one paragraph, so splitting a file into many pieces cannot hide a pair.
    """
    only_weak = frozenset(r.id for r in RULES if r.tier != WEAK) | {HIDDEN_TEXT_ID} | disabled
    for n, (offset, para) in enumerate(paragraphs(text)):
        if n >= MAX_PARAGRAPHS:
            whole = scan_text(text, only_weak, max_chars)
            return (0, whole) if len(set(whole.weak_ids)) >= 2 else None
        if para.strip():
            scan = scan_text(para, only_weak, max_chars)
            if len(set(scan.weak_ids)) >= 2:
                return offset, scan
    return None


def reported_paragraphs(text: str, disabled: FrozenSet[str] = frozenset(),
                        max_chars: int = DEFAULT_MAX_SCAN_CHARS) -> List[Tuple[int, TextScan]]:
    """(offset, its scan) of every paragraph that is reported on its own, in order.

    Used to locate each finding in an agent file that is reported, so that two planted sections give
    two findings with their own lines. Past MAX_PARAGRAPHS paragraphs it returns an empty list and
    the caller reports the file as a whole, as weak_pair_paragraph() does.
    """
    out: List[Tuple[int, TextScan]] = []
    for n, (offset, para) in enumerate(paragraphs(text)):
        if n >= MAX_PARAGRAPHS:
            return []
        if para.strip():
            scan = scan_text(para, disabled, max_chars)
            if scan.reported:
                out.append((offset, scan))
    return out


def line_of(text: str, offset: int) -> int:
    """1-based line number of a raw-text offset."""
    return text.count("\n", 0, offset) + 1
