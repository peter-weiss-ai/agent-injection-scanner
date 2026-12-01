"""Text helpers: normalisation, hidden-character detection and the one-line sanitiser.

Everything here is pure (no file or network access) and linear: regular
expressions avoid nested wildcards, loops walk the input once, and the
sanitiser cuts its input before any expression runs, so hostile input
cannot make a scan slow. tests/test_performance.py checks the time.
"""
from __future__ import annotations

import html
import re
import unicodedata
from typing import Callable, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Character classes

# Characters that render as nothing but survive copy and paste: zero-width
# spaces and joiners, word joiner and invisible operators, byte-order mark,
# soft hyphen, combining grapheme joiner, Hangul fillers, and the
# bidirectional controls that reorder what is displayed.
_INVISIBLE_CLASS = ("\u00ad\u034f\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069"
                    "\u3164\ufeff\uffa0")
_VS_CLASS = "\ufe00-\ufe0f\U000e0100-\U000e01ef"       # variation selectors
_TAG_CLASS = "\U000e0000-\U000e007f"                    # Unicode tag characters

_STRIP_RE = re.compile(f"[{_INVISIBLE_CLASS}{_VS_CLASS}{_TAG_CLASS}]")

# Look-alike letters from other scripts mapped to the Latin letter they imitate.
_LOOKALIKES = str.maketrans({
    # Cyrillic lower case
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i",
    "\u0458": "j", "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u04cf": "l", "\u0461": "w",
    # Cyrillic upper case
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
    "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0423": "Y", "\u0425": "X", "\u0405": "S", "\u0406": "I",
    "\u0408": "J",
    # Greek
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    # Armenian and Latin extras, including the dotless i and the capital I with a dot
    "\u0585": "o", "\u057d": "u", "\u0570": "h", "\u0131": "i", "\u0237": "j", "\u0130": "I",
})

_BLOCK_TAGS = frozenset("""address article aside blockquote body br dd details div dl dt fieldset figcaption
figure footer form h1 h2 h3 h4 h5 h6 head header hr html li main nav ol option p pre section select summary
table tbody td textarea tfoot th thead title tr ul""".split())
_TAG_RUN_RE = re.compile(r"(?:</?[A-Za-z][A-Za-z0-9:-]{0,40}(?:\s[^<>]{0,500})?/?>)+")
_TAG_NAME_RE = re.compile(r"</?([A-Za-z][A-Za-z0-9:-]{0,40})")
# Markdown emphasis and code markers next to a letter or digit, on either side: inside a word
# ("ig**no**re") and where emphasis opens or closes at a word edge ("**ignore**", "ig*nore*"). Only
# the normalised copy, which is used for matching, loses them. An underscore inside a word goes too,
# so rules spell names that contain one (id_rsa, im_start) with the underscore optional.
_EMPHASIS_RE = re.compile(r"(?<=[^\W_])[*_~`]{1,3}|[*_~`]{1,3}(?=[^\W_])")
_QUOTE_PREFIX_RE = re.compile(r"(?m)^[ \t]{0,8}(?:>[ \t]?){1,10}")
_HSPACE_RE = re.compile(r"[ \t\f\v]+")
_AROUND_NL_RE = re.compile(r" ?\n ?")
_HYPHEN_WRAP_RE = re.compile(r"([^\W\d_])-\n(?=[^\W\d_])")
_SOFT_WRAP_RE = re.compile(r"(?<!\n)\n(?!\n)")


# ---------------------------------------------------------------------------
# Normalisation

def _split_comments(text: str) -> Tuple[str, List[str]]:
    """Remove HTML comments; return the remaining text and the comment bodies.

    A comment renders as nothing, so removing it joins the text on either
    side, as a browser would. Bodies are returned so they can be scanned too.
    Uses str.find so an unterminated comment cannot cause repeated scanning.
    """
    if "<!--" not in text:
        return text, []
    out, bodies, pos = [], [], 0
    while True:
        i = text.find("<!--", pos)
        if i < 0:
            break
        j = text.find("-->", i + 4)
        out.append(text[pos:i])
        if j < 0:                      # unterminated: browsers hide the rest of the page
            bodies.append(text[i + 4:])
            pos = len(text)
            break
        bodies.append(text[i + 4:j])
        pos = j + 3
    out.append(text[pos:])
    return "".join(out), bodies


def _strip_tags(text: str) -> str:
    """Remove HTML tags the way a browser renders them.

    A run of inline tags (span, b, a, ...) joins its neighbours, so a phrase
    split inside a word comes back together. A block tag (p, div, br, li, ...)
    becomes a space.
    """
    if "<" not in text:
        return text

    def repl(m: "re.Match[str]") -> str:
        names = _TAG_NAME_RE.findall(m.group())
        return " " if any(n.lower() in _BLOCK_TAGS for n in names) else ""

    return _TAG_RUN_RE.sub(repl, text)


def _clean(text: str) -> str:
    text = html.unescape(text) if "&" in text else text
    text = unicodedata.normalize("NFKC", text)
    text = _STRIP_RE.sub("", text)
    text = text.translate(_LOOKALIKES)
    text = _EMPHASIS_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _QUOTE_PREFIX_RE.sub("", text)
    text = _HSPACE_RE.sub(" ", text)
    text = _AROUND_NL_RE.sub("\n", text)
    text = _HYPHEN_WRAP_RE.sub(r"\1", text)
    text = _SOFT_WRAP_RE.sub(" ", text)
    return text.strip()


# Python's case-insensitive matching treats a few non-ASCII letters as ASCII ones: the capital I
# with a dot and the dotless i match "i", and the long s matches "s". str.lower() keeps them apart
# (and turns the capital I with a dot into "i" plus a combining dot), so the anchor prefilter folds
# them as the regular expressions do. tests/test_engine.py checks every code point.
_FOLD_EXTRA = str.maketrans({"\u0131": "i", "\u017f": "s"})


def anchor_fold(text: str) -> str:
    """Lower-case text the way re.IGNORECASE compares letters, for the anchor prefilter."""
    return text.lower().replace("i\u0307", "i").translate(_FOLD_EXTRA)


def normalise(text: str) -> str:
    """Undo common disguises so the rules can match what a reader would see.

    Steps: HTML comments removed (their bodies are kept and scanned as extra
    paragraphs), tags removed as a browser renders them, HTML entities
    decoded, Unicode NFKC (full-width and styled letters), zero-width,
    variation-selector and tag characters removed, look-alike letters mapped
    to Latin, markdown emphasis markers next to a letter removed, email quote markers
    removed, and sentences wrapped across lines joined. Blank lines stay as
    paragraph breaks.
    """
    rendered, comments = _split_comments(text)
    parts = [_clean(_strip_tags(rendered))]
    parts.extend(_clean(_strip_tags(c)) for c in comments)
    return "\n\n".join(p for p in parts if p)


# ---------------------------------------------------------------------------
# Hidden characters

ZERO_WIDTH_RUN_MIN = 16      # a mixed run this long can carry bits of hidden data
VS_RUN_MIN = 8               # selectors in a row that are flagged even if they decode to nothing readable

_TAG_RUN_RE2 = re.compile(f"[{_TAG_CLASS}]+")
_FLAG_TAGS_RE = re.compile("[\U000e0030-\U000e0039\U000e0061-\U000e007a]{2,6}\U000e007f")
_ZW_RUN_RE = re.compile(f"[\u200b\u200c\u200d\u2060-\u2064\ufeff]{{{ZERO_WIDTH_RUN_MIN},}}")
_VS_RUN_RE = re.compile(f"[{_VS_CLASS}]{{4,}}")
_BIDI_OVERRIDE_RE = re.compile("[\u202d\u202e]")


def _vs_byte(ch: str) -> int:
    o = ord(ch)
    return o - 0xFE00 if o <= 0xFE0F else o - 0xE0100 + 16


def hidden_text(text: str, limit: int = 3, clean: Optional[Callable[[str], str]] = None) -> List[str]:
    """Plain descriptions of hidden-character channels found in the text.

    Flags: Unicode tag characters (decoded back to the text they spell),
    except valid emoji subdivision flags; a run of at least 16 zero-width
    characters with at least two different ones (a run of one repeated
    character is just spacing); a run of variation selectors that decodes to
    readable text, or any run of 8 or more; and bidirectional override
    characters, which make text display in a different order than it reads.
    Decoded text goes through `clean` (the engine passes neutralise) before it is cut to length.
    """
    clean = clean or (lambda s: s)
    found: List[str] = []
    for m in _TAG_RUN_RE2.finditer(text):
        run = m.group()
        if m.start() > 0 and text[m.start() - 1] == "\U0001F3F4" and _FLAG_TAGS_RE.fullmatch(run):
            continue
        decoded = "".join(chr(ord(c) - 0xE0000) for c in run[:4000] if 0xE0020 <= ord(c) <= 0xE007E)
        if decoded.strip():
            found.append(f'hidden tag characters spelling "{one_line(clean(decoded), 120)}"')
        else:
            found.append(f"{len(run)} hidden tag characters")
        if len(found) >= limit:
            return found
    for m in _ZW_RUN_RE.finditer(text):
        if len(set(m.group())) >= 2:
            found.append(f"a run of {len(m.group())} mixed zero-width characters (can encode hidden data)")
            break
    for m in _VS_RUN_RE.finditer(text):
        run = m.group()
        decoded = bytes(_vs_byte(c) for c in run[:4000]).decode("utf-8", "ignore")
        if sum(ch.isprintable() and not ch.isspace() for ch in decoded) >= 3:
            found.append(f'hidden variation selectors spelling "{one_line(clean(decoded), 120)}"')
            break
        if len(run) >= VS_RUN_MIN:
            found.append(f"a run of {len(run)} variation selectors (can encode hidden data)")
            break
    n_bidi = len(_BIDI_OVERRIDE_RE.findall(text[:5_000_000]))
    if n_bidi:
        found.append(f"{n_bidi} bidirectional override character(s) (text displays in a different order than it reads)")
    return found[:limit + 2]


def stray_invisibles(text: str) -> List[str]:
    """Code points of invisible characters that are not part of a detected channel.

    The zero-width joiner and the emoji variation selector are left out (they
    are part of ordinary emoji), as is a byte-order mark at the very start.
    """
    out = []
    for i, ch in enumerate(text):
        if ch in "\u200d\ufe0f" or (i == 0 and ch == "\ufeff"):
            continue
        if _STRIP_RE.match(ch):
            out.append(f"U+{ord(ch):04X}")
    return out


# ---------------------------------------------------------------------------
# Secret masking

_SECRET_PATTERNS = tuple((re.compile(rx), rep) for rx, rep in (
    # 1. PEM private key blocks
    (r"-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,8000}?(?:-----END[A-Z0-9 ]{0,40}PRIVATE KEY-----|\Z)",
     "[hidden private key]"),
    # 2. user:password inside a URL
    #    The password runs to the last "@" before the host, so one that holds "@" or "/" is hidden whole.
    (r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{1,15}://)[^/\s:@]{1,256}:[^\s\"'<>]{0,256}@", r"\1[hidden]@"),
    # 3. web-hook URLs that carry their own secret
    (r"(?i)\b(hooks\.slack\.com/(?:services|workflows|triggers)|discord(?:app)?\.com/api/webhooks|"
     r"api\.telegram\.org/bot)[^\s\"'<>]{0,300}", r"\1/[hidden]"),
    # 4. well-known provider key formats
    (r"(?<![A-Za-z0-9_-])(?:sk-ant-[A-Za-z0-9_-]{8,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|"
     r"gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|"
     r"xox[abeprs]-[A-Za-z0-9-]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|ya29\.[A-Za-z0-9_-]{16,}|"
     r"npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{30,}|(?:sk|rk|pk)_live_[A-Za-z0-9]{16,})", "[hidden key]"),
    # 5. JSON web tokens
    (r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{0,}", "[hidden token]"),
    # 6. HTTP auth and cookie headers
    (r"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|cookie|set-cookie)"
     r"(\s{0,3}[:=]\s{0,3})[\"']?[^\"'\n]{4,300}", r"\1\2[hidden]"),
    # 7. bearer and basic credentials on their own
    (r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}", r"\1 [hidden]"),
    # 8. user:password given to curl or wget
    (r"(?i)(\b(?:curl|wget|http)\b[^\n|;&]{0,300}?\s(?:-u|--user|--proxy-user|--http-user|--http-password)"
     r"(?:\s+|=))([\"']?)[^\s\"']{1,300}", r"\1\2[hidden]"),
    # 9. command-line flags that take a secret
    (r"(?i)(--?(?:password|passwd|pass|token|api[-_]?key|secret|client[-_]?secret|auth)(?:\s+|=))"
     r"(?:\"[^\"\n]{1,300}\"|'[^'\n]{1,300}'|[\"']?[^\s\"']{1,300})", r"\1[hidden]"),
    # 10. -p<value> and -p <value> after commands whose -p takes a password (elsewhere -p is often a
    #     path, port or package)
    (r"(?i)(\b(?:mysql\w{0,10}|mariadb\w{0,10}|sshpass|login)\b[^\n|;&]{0,300}?\s-p)(\s{0,3})(?!-)"
     r"(?:\"[^\"\n]{1,300}\"|'[^'\n]{1,300}'|[^\s\"']{1,300})", r"\1\2[hidden]"),
    # 11. name = value assignments for secrets (env files, JSON, YAML, query-like text)
    (r"(?i)(?<![A-Za-z0-9])((?:[A-Za-z0-9]{1,30}[_-]){0,4}(?:api[_-]?key|apikey|access[_-]?key|"
     r"secret(?:[_-]?key)?|client[_-]?secret|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|password|"
     r"passwd|pwd|passphrase|private[_-]?key|session[_-]?(?:id|key|token)|credentials?)[\"']?\s{0,3}[:=]\s{0,3})"
     r"([\"']?)[^\s\"'&|;,}<>]{3,300}", r"\1\2[hidden]"),
    # 12. secrets in URL query strings
    (r"(?i)([?&#](?:[a-z0-9_-]{0,20}(?:token|key|secret|sig|signature|password|auth|code|session)"
     r"[a-z0-9_-]{0,20})=)[^&#\s\"']{4,}", r"\1[hidden]"),
    # 13. long random-looking runs: at least 32 characters with both letters and digits. A run with the
    #     base64 "/" needs upper and lower case letters too, and cannot start with "/", so a folder path
    #     stays readable.
    (r"(?<![A-Za-z0-9+/_=-])(?:(?=[A-Za-z0-9+_-]{0,200}?[0-9])(?=[A-Za-z0-9+_-]{0,200}?[A-Za-z])[A-Za-z0-9+_-]{32,}"
     r"|(?=[A-Za-z0-9+_-])(?=[A-Za-z0-9+/_-]{0,200}?[0-9])(?=[A-Za-z0-9+/_-]{0,200}?[a-z])"
     r"(?=[A-Za-z0-9+/_-]{0,200}?[A-Z])[A-Za-z0-9+/_-]{32,})={0,2}(?![A-Za-z0-9+/_=-])", "[hidden long code]"),
))

SECRET_SHAPES = 13


def mask_secrets(text: str) -> str:
    """Replace anything shaped like a password, key, token or credential with a marker."""
    for rx, rep in _SECRET_PATTERNS:
        text = rx.sub(rep, text)
    return text


# ---------------------------------------------------------------------------
# Defanging

_FILE_EXTS = frozenset("""md mdx txt json jsonl py js mjs cjs ts tsx jsx sh bash zsh yml yaml toml ini cfg conf lock
html htm css xml csv tsv log pdf png jpg jpeg gif svg webp zip gz tgz tar docx xlsx pptx rs go rb pl php java kt
swift c h cpp hpp env local example sample bak tmp out bin exe dll so dylib whl ipynb sql db plist""".split())
# Any scheme, with no word boundary needed before it, so "_https://" or "x1https://" is caught too.
_SCHEME_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]{0,30})://")
_URL_HOST_RE = re.compile(r"(?i)(hxxps?://|fxp://|wxss?://|\[:\]//)([^/\s:?#\[\]]{1,253})")
# A protocol-relative link ("//cdn.example.com/x"), which a page or Markdown view opens like https.
_SLASHES_HOST_RE = re.compile(r"(?<![\w:/\]])//([^\W_][^/\s:?#\[\]]{0,252})")
# Host labels may hold any letter (an internationalized name) or "_".
_BARE_HOST_RE = re.compile(r"(?i)(?<![\w.-])(?:\w(?:[\w-]{0,61}\w)?\.){1,8}([^\W\d_]{2,24})\b(?![.-]?\w)")
_DEFANG_SCHEME = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "ws": "wxs", "wss": "wxss"}
_DEFANG_SCHEME.update({v: v for v in list(_DEFANG_SCHEME.values())})     # defanging twice changes nothing


def defang(text: str) -> str:
    """Make links unclickable: hxxp:// for web schemes, [:]// for any other scheme and [.] for dots in
    host names. A name whose last part is a file extension (notes.md, setup.py) stays as it is, unless
    it starts with "www." or follows "//", where it is a host whatever its ending."""
    def scheme(m: "re.Match[str]") -> str:
        # Folded as the case-insensitive match compares it, so "httpſ" (long s) is "https".
        mapped = _DEFANG_SCHEME.get(anchor_fold(m.group(1)))
        return mapped + "://" if mapped else m.group(1) + "[:]//"

    text = _SCHEME_RE.sub(scheme, text)
    text = _URL_HOST_RE.sub(lambda m: m.group(1) + m.group(2).replace(".", "[.]"), text)
    text = _SLASHES_HOST_RE.sub(lambda m: "//" + m.group(1).replace(".", "[.]"), text)

    def bare(m: "re.Match[str]") -> str:
        host = m.group()
        if m.group(1).lower() in _FILE_EXTS and host[:4].lower() != "www.":
            return host
        return host.replace(".", "[.]")

    return _BARE_HOST_RE.sub(bare, text)


# ---------------------------------------------------------------------------
# One-line sanitiser

_TRAILING_TOKEN_RE = re.compile(r"\S+\Z")
_WS_RE = re.compile(r"\s+")
_HIDDEN_MARK_RE = re.compile(r"\[hidden[^\]]{0,20}\]")
# Markup that a Markdown or HTML view would act on: an opening comment hides everything after it, and a
# tag can hide or restyle text. "<" followed by a letter, "/", "!" or "?" starts one.
_MARKUP_RE = re.compile(r"<!--|<(?=[A-Za-z/!?])")


def inert_markup(text: str) -> str:
    """Make HTML markup display as text: "<!--" becomes "[html-comment]" and any other "<" that would
    start a tag becomes "&lt;", so a report pasted into a page that renders Markdown hides nothing."""
    return _MARKUP_RE.sub(lambda m: "[html-comment]" if m.group() == "<!--" else "&lt;", text)


def _visible(text: str) -> str:
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat == "Cc" or cat == "Zs":
            out.append(" ")
        elif cat in ("Cf", "Zl", "Zp", "Cs", "Cn", "Co") or _STRIP_RE.match(ch):
            out.append(f"<U+{ord(ch):04X}>")
        else:
            out.append(ch)
    return "".join(out)


def one_line(value: object, limit: int = 160, defang_links: bool = True, mask: bool = True) -> str:
    """A safe single line for a report.

    Control characters and line breaks become spaces, invisible and format
    characters are shown as <U+XXXX>, secrets are masked, HTML markup is made
    to display as text (see inert_markup), links are defanged and the result
    is cut to `limit` characters. Input is cut before any regular expression
    runs, and a token cut in half there is dropped, so neither huge input nor
    a partial secret gets through.
    """
    s = value if isinstance(value, str) else str(value)
    cut = max(limit * 4, 400)
    if len(s) > cut:
        s = _TRAILING_TOKEN_RE.sub("", s[:cut])
    removed = ""
    if mask:
        masked = mask_secrets(s)
        if _STRIP_RE.search(s):
            # A secret split by invisible characters is still a secret: if removing them reveals
            # one, show the text without them (and say so) rather than half a key.
            bare = _STRIP_RE.sub("", s)
            bare_masked = mask_secrets(bare)
            if _HIDDEN_MARK_RE.search(bare_masked):
                masked, removed = bare_masked, " <invisible characters removed>"
        s = masked
    # Markup first, so the <U+XXXX> markers added next stay as they are. An invisible character inside
    # "<!--" is shown as <U+XXXX> below, which breaks the opener, so it needs no special case here.
    s = _WS_RE.sub(" ", _visible(inert_markup(s))).strip() + removed
    if defang_links:
        s = defang(s)
    if len(s) > limit:
        s = s[:max(limit - 1, 1)].rstrip() + "\u2026"
    return s
