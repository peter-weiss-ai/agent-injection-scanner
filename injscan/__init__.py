"""injscan: a read-only, deterministic scanner for prompt-injection text aimed at a coding agent.

It checks the files Claude Code reads on its own and its session
transcripts for text aimed at an AI reader, hidden characters and risky
follow-on actions. No AI model is involved; it reads and reports.
"""

__version__ = "0.1.0"
