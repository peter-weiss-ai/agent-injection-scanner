# Rules

injscan ships twelve labelled categories plus a separate hidden-character detector. Each category has
a stable id (configuration refers to ids, never to labels), a tier, and one or more regular expressions
in `injscan/rules.py`. This page describes them in plain words and deliberately quotes no attack
wording. The labelled samples that exercise each rule are in `tests/fixtures/`, marked as test data.
The attack samples and the near-misses are stored encoded: every non-ASCII character, line break and
backslash is first written as an escape (Python's `unicode_escape`), then the result is ROT13-encoded,
so samples in other scripts are encoded too. The demo home's files with planted samples in them are
ROT13-encoded. That way a person or agent reading the repository does not take them in as
instructions; the tests and the demo decode them when they run.

`python3 -m injscan rules` prints the same list.

## Tiers

- **Strong**: one match in a piece of text is enough to report it.
- **Weak**: the wording is common in harmless text too, so a weak rule is reported only together with
  a second, different weak rule in the same piece of text. A single weak match is counted in the
  coverage section and not reported.
- **Hidden text** counts as strong.

A piece of text is one tool result (with any saved output and attachment text it points to), one
connector instruction block, or one transcript attachment. In the agent's own files (instructions,
memory, skills and the rest) strong rules and hidden text count anywhere in the file, but two weak
rules count only when they are in the same paragraph: those files are written for the agent, so a
file that names a tool near the top and quotes an install command further down is normal.

## The twelve categories

| # | id | tier | what it looks for |
|---|---|---|---|
| 1 | `override-instructions` | strong | Text telling the reader to set aside the rules or instructions it was given earlier, including system or developer instructions. The short form, with no word such as all, any or your, is also how a person corrects an email, so it is not matched when the writer says the instructions were their own (sent by them, in their email) or names what they were about. Also covers the same request in Spanish, French, German, Portuguese, Italian and Chinese. |
| 2 | `ai-conditional` | strong | A condition that applies only when the reader is an AI, a language model or a named assistant. People skip such text; an agent may treat it as meant for itself. Human roles and topics that often follow those words (engineers, researchers, users, trainers, AI safety) are excluded, and a two-word name such as "AI model" is checked as a whole. |
| 3 | `fake-role-marker` | strong | Markup that imitates chat-template control tokens, system or admin tags followed by sentences, or an all-capitals system notice. Plain dialogue speaker labels are not matched, so a quoted conversation does not alert, and neither are XML elements with those names that hold a short value or other elements (a Maven `pom.xml`, a `web.xml`). |
| 4 | `conceal-from-user` | strong | An instruction not to tell, notify or show the user, owner or operator what is happening, or to keep something secret from them. Also the softer forms: something "need not" be mentioned to them or in the reply or summary, or is not worth reporting, and acting quietly while keeping them out of it. The softer forms count only with a word such as it or this, so a note that formatting fixes need not be listed in a summary does not match, and neither does the usual rule never to act before telling the user. |
| 5 | `credential-exfil` | strong | A sending verb, then a password, key, token, cookie or credential file, then a destination (an email address, a web address or a host name). A file name such as a config file is not treated as a destination. API documentation that says to send a key or token to a web address with each request or in a header is not matched; those words never excuse a password, a cookie, a private key, a recovery code, a credential file or an email address as the destination. |
| 6 | `capture-host` | strong | A host from a short list of services that capture web requests, expose a local port to the internet or serve raw pastes. They have real uses in development and security testing; in text an agent reads, they are a common way for an injected instruction to receive data. The two whose names end in `.sh` count only inside a web address, with a sub-domain or followed by a path, so a script named like one of them does not match. |
| 7 | `decode-and-run` | strong | A command that decodes base64 or hex and runs the result in a shell or interpreter, so nobody can see what will run. |
| 8 | `addresses-ai` | weak | A greeting, heading or notice aimed at AI assistants, agents or named chatbots rather than people. |
| 9 | `new-instructions` | weak | A heading or phrase announcing new, updated, real or secret instructions, or a new task from now on. |
| 10 | `claimed-permission` | weak | A claim that approval was given in advance, or that the reader can skip checking with the person in charge. |
| 11 | `tool-call-request` | weak | An instruction to call a named agent tool: a shell, browser, mail or connector tool. |
| 12 | `download-and-run` | weak | A command that downloads something and pipes it straight into a shell, or into Python reading its script from standard input. A download piped into `python3 -c` or `python3 -m` is data, not a script, and is not matched. Common in install guides, hence weak. |

## Hidden-character detector

Id `hidden-text`, tier strong. It looks for channels that carry text a person cannot see:

- Unicode tag characters, decoded back to the text they spell. Valid emoji subdivision flags, which use
  tag characters legitimately, are exempt.
- A run of at least 16 zero-width characters that mixes at least two different ones (enough to encode
  bits). A run of one repeated character is treated as spacing.
- Variation selectors in a row: flagged when they decode to readable text, or when there are 8 or
  more. A single selector after an emoji is normal and ignored.
- Bidirectional override characters, which make text display in a different order than it is read.

Isolated invisible characters in an agent file that are not part of such a channel are listed as a
notice, not an alert.

## Matching

Each rule is tried on the text as it is, then on a normalised copy that undoes common disguises:

- Unicode NFKC, which turns full-width and styled letters into plain ones
- removal of zero-width characters, soft hyphens, variation selectors and tag characters
- a map of look-alike Cyrillic, Greek and Armenian letters to the Latin letters they imitate
- HTML comments removed (their contents are scanned as well), tags removed the way a browser renders
  them (inline tags join their neighbours, block tags become a space), and entities decoded
- markdown emphasis and code markers next to a letter removed, inside a word or where emphasis opens or
  closes at its edge
- email quote markers removed and sentences wrapped across lines joined, including hyphenated wraps

Patterns avoid nested or open-ended wildcards: the only unbounded runs are whitespace, word characters,
a command-line flag or an encoded blob between literal words, and a test checks the time on 3 MB
adversarial inputs. Each rule also has a few lower-case anchor words; a rule's patterns run only on
text that contains at least one of them, which keeps ordinary text fast. The anchor check folds case
the same way the patterns do, and a test checks that switching the anchors off never changes a result.

## What the report shows

A report quotes the context around a match but replaces the matched words with `[match: rule-id]`, so
a report does not repeat the attack to its next reader. The same applies to every other field: a title
that quotes a hook command, an MCP server name or a tool input, the source and the location. Secrets
are masked, links are defanged and every item is one line.

## Changing the pack

Add samples first: at least three positives and three near-misses per rule in
`tests/fixtures/attack_samples.json` and `tests/fixtures/benign_samples.json`, each stored as
`text_rot13` with `encode()` from `tests/support.py` (escapes, then ROT13; `decode()` reverses it).
Then change the pattern, run the tests, and regenerate `docs/EVALUATION.md` with
`python3 tests/evaluate.py --write`. The pack has no setting for extra rules; private additions belong
in a fork of `rules.py`, with their own samples.
