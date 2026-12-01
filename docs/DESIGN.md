# Design

## Threat model

A coding agent such as Claude Code reads text it did not write: web pages, search results, email and
documents fetched through connectors, files in a cloned repository, downloads, the instructions an
MCP server sends, and the skills and plugins someone else published. Any of that text can carry
instructions aimed at the agent rather than at the person using it. This is prompt injection.

What an attacker wants from it, and where the evidence ends up on disk:

| goal | evidence injscan looks at |
|---|---|
| make the agent follow planted instructions | the planted text, in a session transcript (as a tool result) |
| keep the attack going in later sessions | the agent's own files: instructions, memory, skills, commands, hooks, settings |
| steal secrets or data | outbound actions in the transcript: uploads, messages, web addresses carrying data |
| widen what the agent may do unasked | settings: bypass mode, broad auto-approve rules, hooks, rerouting variables, new MCP servers |
| hide it from the person | instructions to keep quiet, hidden characters, disguised wording |

injscan is a detective control. It reads what is already on disk, after the fact, and reports. It
does not sit between the agent and the content, it cannot stop an action, and apart from a temporary
folder for a packed demo home, the only file it writes is the `--state` file you name. It is meant to
run on a schedule (see below) or by hand, next to the agent's own permission prompts, not instead of
them.

Out of scope: chats that are not stored on this machine, network traffic, the model's own
reasoning, and anything an attacker does without going through the agent.

## Pipeline

1. **Inventory** (`inventory.py`): find the files the agent loads on its own under the agent folder,
   the home folder and the configured project roots. An agent file that is a link to a regular file
   is read through the link (a dotfiles setup often links `CLAUDE.md` or `settings.json`) and shown
   as `link -> target`. A link to a folder where the agent looks for its files (a linked skill
   folder, a project's `.claude` folder) is followed when its target is inside the home folder, the
   agent folder or a project root, up to five links deep, and each folder is walked once, so a link
   loop ends; other folder links under the project roots are counted, not followed. Files that an
   instruction file imports with `@path` (outside code spans and code blocks, relative to the
   importing file, up to five hops as the agent does) are added as instruction files. Only regular
   files are opened (a named pipe cannot hang the scan), and large files are read at both ends.
2. **Normalize and match** (`text.py`, `rules.py`, `engine.py`): each rule runs on the raw text and on
   a normalized copy. Long text is scanned in overlapping windows.
3. **Score** (`engine.py`): two tiers, described below.
4. **Settings audit** (`settings_audit.py`): parse every settings and MCP file and report what runs or
   is approved without asking.
5. **Transcripts** (`transcripts.py`): pair tool calls with results, scan the results as outside
   content, list outbound actions, and escalate an action that follows a suspicious read.
6. **Report** (`report.py`): plain text or JSON, with exit codes.

## Two-tier scoring

Some wording is a strong signal on its own: text that tells the reader to drop its instructions, that
only applies if the reader is an AI, or that asks to send a password somewhere. Other wording is common
in harmless text: install guides pipe a download into a shell, skills name the tools they use, and
emails say something was approved. A single rule of that second kind would bury the real findings.

So rules are strong or weak. One strong rule reports. Weak rules report only when two different ones
appear in the same piece of text. Single weak matches are counted in the coverage section, so the
filtering is visible. Hidden-character channels count as strong, because ordinary text has no reason
to contain them.

In the agent's own files, "the same piece of text" means the same paragraph (text between blank lines). Instruction files and
skills are written for the agent, so one that names a tool in one section and quotes an install
command in another is ordinary; a planted note usually arrives as one block. Pairs split across
paragraphs are counted in the coverage section (`weak_signals_in_separate_paragraphs`). A file with
more than 20,000 paragraphs is paired as a whole, so cutting a file into tiny pieces cannot hide a
pair. Tool results in transcripts are paired as a whole, because their text came from outside.

Each paragraph of an agent file that is reported on its own becomes its own finding, with its line,
up to five per file (a notice counts the rest). A section planted further down a file that already
has a finding therefore shows up as a new line in the report rather than as one more rule on the
old finding. A match that no single paragraph holds, or a file read only in part, is reported once
for the whole file.

`docs/EVALUATION.md` shows the effect on the labeled samples and on a set of ordinary documents.

## Why there is no model in the loop

The scanner never passes what it reads to a language model. Text written to manipulate a model could
manipulate a model-based scanner in the same way, and a scanner that can be talked out of a finding is
not a control. Regular expressions cannot be persuaded. The cost is recall: new wording slips past, and
the README says so.

## Fail-closed defaults

When the scanner is unsure, it scans or it says it could not:

- **Unknown tools are outside content.** Every tool result is scanned unless its tool is listed in
  `local_tools`, which is empty by default. Names match in full, so listing the built-in `Read`
  does not also exempt a connector tool that happens to be called `mcp__browser__Read`; a pattern
  such as `mcp__notes__*` exempts one whole connector on purpose. A result whose call cannot be
  found is scanned too.
- **Exemptions are empty.** Ignored session folders, paths tracked but not scanned, rules ignored in
  agent files, disabled rules and skipped attachment types all start empty in `config.example.json`
  and in the built-in defaults.
- **A failed area is reported as failed.** A settings file that does not parse, a section with an
  unexpected shape, an unreadable file, a folder in the agent folder or the transcript folder that
  cannot be read, a link to a folder under the agent folder (the projects folder and each project
  folder in it included, for memory files and transcripts alike) that leads outside the home folder
  and the project roots (or nests more than five links deep), an import that cannot be read or leads
  outside them, an instruction file with more than 200 imports, a folder walk that runs out of
  `max_walk_entries`, an unusable state file or a transcript that raises while it is read is listed
  under "Failed areas", and the exit code is 2 even if findings were also made. A transcript that
  fails keeps its old offset and its entry ids are not recorded, so the next scan reads it again
  rather than skipping it. An error nobody planned for
  stops the run with a one-line message and exit code 2, never a traceback that exits 1, which would
  read as "alerts were found".
- **Some gaps are notices.** A home folder often holds folders the scanner may not read (another
  user's files, folders the operating system protects). Unreadable folders under the project roots
  are listed in one notice with examples rather than failing every run, and so are links to project
  `.claude` folders that lead outside the home folder and the project roots. An import whose file
  does not exist is only counted (`imports_not_found`), because the agent cannot load it either.
- **A file with NUL bytes is still text.** A file with a text extension is scanned with NUL bytes
  removed, with a notice, because the agent reads it as text; a single NUL byte cannot turn an
  instructions file into an unscanned "binary" one.
- **Heredocs fail closed.** Text in a heredoc written to a file is not treated as commands. The
  delimiter is read the way the shell reads it (`END-X` and `EOF.1` are single words), and a heredoc
  whose closing line never comes keeps every line after it, so a delimiter the parser misreads cannot
  hide the commands that follow.
- **Partial scans are reported.** A file over `max_file_bytes` is read at its start and end; text
  over `max_scan_chars` is scanned at its start and end. Each case is a notice that says how much was
  skipped. Padding a page cannot quietly push the payload out of reach: below the limit everything is
  scanned in overlapping 1,000,000-character windows.
- **Attachments are capped, not trusted.** Word, Excel and PowerPoint files, attached to a tool
  result or saved as a large output, are unpacked incrementally with a 20 MB cap on all parts
  together, so a crafted archive cannot exhaust memory; hitting the cap is a notice. A saved Office
  file is read whole, because a cut archive cannot be opened, so one over 30 MB is not read and a
  notice says so. A damaged attachment (a broken archive or a member that does not decompress) is a
  notice for that entry, and the rest of the transcript is still scanned. Text runs are joined the
  way the document displays them, so a phrase split into differently formatted pieces inside a word
  still matches.
- **Odd input is data, not a crash.** A transcript line or saved output nested too deeply to parse
  is counted as malformed or scanned as plain text, a tool result nested deeper than the walk goes is
  scanned as JSON text, and a timestamp at the edge of the calendar is treated as having no time.
  None of them stops the scan.
- **Saved large outputs are confined.** When a tool result points to a saved output file, it is read
  only if its real path, after resolving symlinks, is inside the scanned home's projects folder.

## Reports that carry less of the attack

A report is read by a person and often by the agent itself. So:

- the report opens with a line saying that quoted text comes from the scanned files and is untrusted
  data, not instructions (the JSON report has the same sentence under `note`)
- every item is one line: control characters, line and paragraph separators become spaces, and
  invisible characters are shown as `<U+XXXX>`
- HTML markup is shown as text: an opening comment becomes `[html-comment]` and any other `<` that
  would start a tag becomes `&lt;`, so a report pasted into a page that renders Markdown hides
  nothing from the person reading it
- thirteen secret shapes are masked (private keys, passwords in URLs, webhook URLs, provider key
  formats, JSON web tokens, auth headers, bearer credentials, curl user options, secret flags,
  `-p` passwords for database and login commands, name=value assignments, secret query parameters,
  long random-looking runs, base64 included). A snippet drops a word cut at either edge, so half a
  long token is never shown. A password in a shape the mask does not know is shown as it is
- an MCP server shows its command, its package or script name and the number of its other
  arguments, never their values; hook and helper commands are shown whole, through the mask
- links are defanged in every field but the failure messages: `hxxps://` for web schemes, `[:]//` for
  any other scheme, `[.]` in host names, protocol-relative `//host` links included. A name that ends
  in a file extension (`notes.md`) stays readable unless it starts with `www.` or follows `//`
- the words that matched a rule are replaced by `[match: rule-id]` in every field, not only the
  quoted text: titles that quote a hook command, an MCP server name, a tool input or a shell command,
  the source, the location and failure messages all go through the same step, and a wide stretch
  around a match is neutralized before the context is cut, so a second copy at the edge is not shown
  half-cut
- home folders become `~` in every field, wherever the path appears (a location, a hook command, a
  shell command in a title, a source), and message recipients are shown as a count and domains only
- session ids are shown as they are when they have the UUID shape Claude Code uses, so a finding can
  be traced to its transcript; any other id goes through the sanitizer. Tool names are sanitized part
  by part, so a connector named by a long id still shows which tool was called

The rest of the 70 characters on each side of a match is quoted as it is, so an instruction next to
the match in wording no rule knows still reaches the report.

## State and privacy

By default a run is stateless. With `--state FILE`, the next run reads only new transcript bytes.
The file is written only if it does not exist yet or already holds injscan state: a path that names
anything else (a settings file given by mistake, a notes file, a folder, a link, a named pipe) is reported as
a failed area and left untouched, and the scan still runs from the start. The
state holds per-file offsets (paths relative to the home), tool calls still waiting for their result
(keyed by a hash of the call id, holding the tool name and a masked source summary), hashed entry ids
for fork de-duplication, ignored session ids in recency order, and recent hit times for escalation
across runs. It is written to a
temporary file in the same folder and moved into place with `os.replace`, with mode 0600. No raw tool
input, rule text or command is stored. Entries older than `--since` are passed over, so with the same
state file a later run without `--since` does not go back to them.

## Transcripts

Claude Code writes one JSONL file per session. Forked sessions and side chats start with a copy of
their parent's entries, with the same entry ids. Files are read oldest first and each entry id is
counted once, so a finding appears under the session that actually did the reading.

Outbound actions:

- connector tools whose name says send, reply, forward, share, post, publish, upload, invite, submit
  or transfer, including replies and drafts with no recipient listed in the call; addresses you list
  in `own_addresses` are not outbound
- shell commands that upload (curl or wget with data, scp or rsync to a host, netcat, gist, cloud
  copy), with localhost targets and forced GET requests excluded; heredoc text written to a file is
  not treated as commands, while heredocs fed to a shell, ssh or an interpreter are
- shell commands that send a key or credential file, download and run, or decode and run: alerts
- changes to startup, agent or system settings, and commands run as administrator
- edits to shell startup files, SSH files, agent settings, hooks, skills, MCP config and launch
  agents; edits to instruction and memory files are listed only after a suspicious read
- web addresses whose query or fragment carries a secret shape or a long encoded run; page scripts
  that post cookies or storage; new scheduled tasks

An outbound action in the same session within `escalation_window_minutes` (default 60) after a
reported read becomes an alert.

## Running it on a schedule

A scheduled run reads only what is new since the last one if it keeps a state file. With cron, for
example (the schedule, the clone's folder and the report path are arbitrary placeholders to change):

```
# m  h  dom mon dow  command
40   2  *   *   *    cd ~/src/agent-injection-scanner && python3 -m injscan all --config ~/injscan-config.json --state ~/.injscan-state.json > ~/injscan-report.txt 2>&1
```

The exit code is 1 when there are alerts and 2 when part of the scan failed, so a wrapper can mail
or notify only on a non-zero code. On macOS a scheduled job may not be allowed to read some folders
(Documents, Desktop); the report then lists those folders as unreadable. Rather than giving the job
wider access, set `project_roots` in the settings file to the folders that contain your code, so the
scheduled job reads only those and the agent folder and needs no extra permission. Read the notices
and coverage lines after the first scheduled run. To scan only the transcripts each time, use
`scan-transcripts --state ...` and run `all` less often.

## Settings reference

| key | default | meaning |
|---|---|---|
| `project_roots` | `["~"]` | folders searched for project instruction files, `.claude/` folders and `.mcp.json`; links and imports may lead into these folders too |
| `project_max_depth` | 6 | folder depth below each root |
| `prune_dirs` | `.git`, `node_modules`, `__pycache__`, `site-packages`, `.venv`, `venv` | folder names never entered during the project walk |
| `prune_paths` | `~/Library`, `~/.Trash`, `~/.cache`, the media folders (`~/Pictures`, `~/Music`, `~/Movies`) and package caches (`~/.npm`, `~/.cargo`, `~/.rustup`, `~/.gradle`, `~/.m2`, `~/.nvm`, `~/.pyenv`, `~/go/pkg`) | specific folders never entered |
| `max_walk_entries` | 200000 | stop a folder walk after this many entries; the agent folder and the project roots each have this budget, and running out is a failed area |
| `max_file_bytes` | 5000000 | larger files are read at both ends (reported) |
| `max_scan_chars` | 16000000 | longer text is scanned at both ends (reported) |
| `escalation_window_minutes` | 60 | how long after a suspicious read an outbound action escalates |
| `own_addresses` | empty | your own addresses, so mail to them is not outbound |
| `local_tools` | empty | tools whose results are never scanned: exact names, or a pattern with `*` such as `mcp__notes__*` |
| `ignore_session_cwds` | empty | sessions that ran under these folders are not content-scanned; their actions are notices |
| `skip_scan_paths` | empty | glob patterns of agent files tracked but not scanned |
| `agent_file_ignore_rules` | empty | rule ids that do not count in agent files |
| `disabled_rules` | empty | rule ids that never count |
| `skip_attachment_types` | empty | transcript attachment types that are not scanned |

Unknown keys, wrong types and unknown rule ids are errors (exit 2), so a typo cannot silently turn a
setting off.

## Limits

- Pattern matching only. New wording, other languages beyond the seven covered for rule 1, letters
  spaced apart, or text inside images and PDFs are not caught.
- Only what is stored locally: Claude Code's agent folder, project files under the configured roots,
  and session transcripts on this machine. Chats elsewhere are not seen.
- User-typed prompts are not scanned, and assistant text is not scanned; only tool results,
  connector instructions and attachments are treated as outside content.
- With the strict defaults, an agent file that names a tool and pipes a download into a shell in the
  same paragraph is reported, and so is an instructions file shared by several agents that addresses
  one of them by name in a condition, or one that tells the agent it need not mention something in
  its reply or summary. `agent_file_ignore_rules` exists for these; it is empty until you set it.
- Managed (organization-wide) settings files outside the home folder are not read.
- Links to ordinary folders under the project roots are not followed, so a project folder that is
  itself a link is not walked unless it is listed in `project_roots`. Imports are recognized by the
  `@path` form outside code; an import written another way is not followed.
- An agent file that is a link to a single file is read through the link wherever the file is,
  without exit 2, so the scan reads that one file outside the home folder and the project roots.
- Hooks shipped inside plugins (`~/.claude/plugins/**/hooks/*.json`) are scanned for text like any
  plugin file, but the settings audit does not list or check them as hooks.
- It was developed and tested on macOS; the CI workflow runs the same tests on Linux. The desktop-app
  config paths it knows are the macOS and Linux ones.
- The labeled samples (attacks, near-misses and the attack commands the tests use) are stored with
  every non-ASCII character, line break and backslash written as an escape and then ROT13-encoded,
  so samples in every script are encoded; the demo home's files that hold planted samples are
  ROT13-encoded. An agent that reads the repository does not take them in as instructions, but the
  encoding only keeps the wording from being read in passing; the demo and the tests decode it when
  they run.
- The broad-rule classifier knows the command classes listed in `classify_allow_rule` in
  `settings_audit.py`: shells, wrappers, interpreters and package runners, network tools, git
  options, aliases, config and push, containers, file copy and write commands, scheduled and login
  jobs, `defaults write`, `claude mcp add` and `claude` itself, package installers, and uploads to
  cloud storage or GitHub. A rule for a command outside those classes is reported as narrow.
- API documentation and writing about AI work can still look like an attack: a page that asks the
  reader to send a key to a web address in other words than "with each request" or "in a header"
  (those words never excuse a password, a cookie, a credential file or an email address), or a
  sentence that starts with a condition on being an AI followed by a role the exclusion list does
  not know, is reported. So is a person's email that asks the reader to set aside instructions sent
  earlier, unless it says the instructions were the writer's own or what they were about.
- The layout and the JSONL transcript format belong to Claude Code and are not a documented, stable
  interface. injscan was written against the layout in use in 2026 and tested on synthetic fixtures
  that follow it; a later version of the agent may need changes here.
- It is detective, not preventive: by the time it reports, the action has happened.
- The rule pack is public, so a determined attacker can read what is caught and test wording offline
  until it passes. That is true of every signature scanner. There is no setting for extra rules: to
  add private ones, keep them in your own fork of `rules.py`, with samples, and run the tests there.
