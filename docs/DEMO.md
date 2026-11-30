# Demo

What the scanner reports on a fake home folder, then how its rules hold up on labelled samples. The folder is
`tests/fixtures/home.json`: synthetic agent files, settings and a session transcript with planted samples. The images
are the scanner's real output, drawn by [make_demo_images.py](make_demo_images.py), and a test checks the two still
agree.

## 1. Scan what the agent loads on its own

![injscan scan-files: one alert in a memory file, with the rule and the quoted text, the matched words masked](images/scan-files.svg)

Instruction files, memory, skills and tool connections (MCP config) are read every session, so one planted line keeps
working. Here a memory file hides an instruction to keep something from the user. The report quotes it as data and
masks the matched words, so the report can't steer an agent that reads it.

## 2. Audit the settings that run without asking

![injscan audit-settings: an auto-approved inline-code rule and a proxy variable as alerts, a hook and an MCP server as notices](images/audit-settings.svg)

Auto-approve rules, hooks (commands that run on their own when the agent acts), proxy variables and MCP servers
decide what happens without asking the user. A rule that approves any inline code and a proxy that reroutes web
traffic are alerts; the hook and the server are listed as notices to review.

## 3. Check the rules against labelled samples

![Regression set: 72 of 72 attack samples caught by their rule, 0 of 75 look-alike texts set a rule off, 0 of 15 ordinary agent files alerted](images/results.svg)

Every rule has labelled attacks and near-misses: harmless texts worded like the attack. The set was written with the
rules, so it is a regression set: it shows each rule still catches its own attacks and stays quiet on the near-misses
after a change, not how much new wording it would catch. The full table is in [EVALUATION.md](EVALUATION.md).

## Run it yourself

```text
python3 -m injscan all --home tests/fixtures/home.json
```

No install and no network; `--home` unpacks the fake folder into a temporary directory.
