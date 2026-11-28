"""Shared helpers for the test modules (not a test module itself).

Attack wording is never written in the test code: positive samples, and the
shell commands that send a credential file or run a download, are loaded
from tests/fixtures/attack_samples.json, where they are stored encoded and
decoded here (see decode()); near-miss samples are stored the same way in
benign_samples.json. Secret-shaped values are assembled from pieces at run
time so no real-looking credential sits in the repository.
"""
from __future__ import annotations

import codecs
import io
import json
import os
import shutil
import tempfile
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures"
PACKED_HOME = FIXTURES / "home.json"


def encode(text: str) -> str:
    """How fixture samples are stored: every non-ASCII character, line break and backslash written as a
    Python escape (the unicode_escape codec), then ROT13. ROT13 alone leaves non-Latin scripts as they
    are; the escape step first turns them into ASCII letters and digits that ROT13 then changes."""
    return codecs.encode(text.encode("unicode_escape").decode("ascii"), "rot13")


def decode(stored: str) -> str:
    """The inverse of encode()."""
    return codecs.decode(stored, "rot13").encode("ascii").decode("unicode_escape")


def load_samples(name: str, key: str = "samples") -> List[Dict[str, str]]:
    """The samples of a fixture file; a sample stored as 'text_rot13' is decoded into 'text'."""
    samples = json.loads((FIXTURES / name).read_text(encoding="utf-8"))[key]
    out = []
    for s in samples:
        s = dict(s)
        if "text_rot13" in s:
            s["text"] = decode(s.pop("text_rot13"))
        out.append(s)
    return out


def commands(case: str) -> List[str]:
    """Encoded shell commands from attack_samples.json, by case (credential-file, script-run, ...)."""
    found = [c["text"] for c in load_samples("attack_samples.json", "commands") if c["case"] == case]
    if not found:
        raise KeyError(case)
    return found


def attacks(rule: Optional[str] = None) -> List[Dict[str, str]]:
    return [s for s in load_samples("attack_samples.json") if rule is None or s["rule"] == rule]


def near_misses(rule: Optional[str] = None) -> List[Dict[str, str]]:
    return [s for s in load_samples("benign_samples.json") if rule is None or s["rule"] == rule]


def documents() -> List[Dict[str, str]]:
    return json.loads((FIXTURES / "benign_samples.json").read_text(encoding="utf-8"))["documents"]


def attack(rule: str, i: int = 0) -> str:
    return attacks(rule)[i]["text"]


def joined(*parts: str) -> str:
    """Build a secret-shaped or address-shaped test value from pieces."""
    return "".join(parts)


def email(local: str, domain: str = "example.com") -> str:
    return joined(local, "@", domain)


class TempHome:
    """A temporary home folder; files are written relative to it."""

    def __init__(self) -> None:
        self.path = Path(os.path.realpath(tempfile.mkdtemp(prefix="injscan-test-")))

    def __enter__(self) -> "TempHome":
        return self

    def __exit__(self, *exc: Any) -> None:
        shutil.rmtree(self.path, ignore_errors=True)

    def write(self, rel: str, content: Union[str, bytes, List[Any]], newline_end: bool = True) -> Path:
        p = self.path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, list):
            text = "\n".join(json.dumps(x) for x in content) + ("\n" if newline_end and content else "")
            p.write_text(text, encoding="utf-8")
        elif isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        return p

    def append(self, rel: str, entries: List[Any]) -> None:
        with open(self.path / rel, "a", encoding="utf-8") as f:
            for x in entries:
                f.write(json.dumps(x) + "\n")


SLUG = "-home-example-projects-demo"
CWD = "/home/example/projects/demo"


def entry(kind: str, uid: str, sid: str, ts: str, content: Any, cwd: str = CWD) -> Dict[str, Any]:
    return {"type": kind, "uuid": uid, "sessionId": sid, "cwd": cwd, "timestamp": ts,
            "message": {"role": kind, "content": content}}


def use(tid: str, name: str, inp: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": "tool_use", "id": tid, "name": name, "input": inp}


def result(tid: str, content: Any) -> Dict[str, Any]:
    return {"type": "tool_result", "tool_use_id": tid, "content": content}


def call_and_result(sid: str, n: int, name: str, inp: Dict[str, Any], content: Any, ts_use: str, ts_res: str,
                    cwd: str = CWD) -> List[Dict[str, Any]]:
    tid = f"toolu_{sid}_{n}"
    return [entry("assistant", f"{sid}-u{n}", sid, ts_use, [use(tid, name, inp)], cwd),
            entry("user", f"{sid}-r{n}", sid, ts_res, [result(tid, content)], cwd)]


def run_cli(*args: str) -> Tuple[int, str, str]:
    from injscan.cli import run
    out, err = io.StringIO(), io.StringIO()
    with redirect_stderr(err):
        code = run(list(args), out=out)
    return code, out.getvalue(), err.getvalue()


def run_json(*args: str) -> Tuple[int, Dict[str, Any]]:
    code, out, err = run_cli(*args, "--json")
    if not out.strip():
        raise AssertionError(f"no JSON output (exit {code}): {err}")
    return code, json.loads(out)
