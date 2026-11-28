"""The rule pack: twelve labelled categories of text aimed at an AI agent.

Each rule has a stable id (configuration refers to rules by id, never by
label), a tier, a plain description and one or more regular expressions.
Strong rules alert on their own. Weak rules alert only together with a
second, different weak rule in the same piece of text. The hidden-character
detector in text.py is separate from these twelve and counts as strong.

Patterns avoid nested or open-ended wildcards: the only unbounded runs are
whitespace, word characters, a command-line flag or an encoded blob between
literal words, so the time a search takes grows linearly with the size of
the text. tests/test_performance.py checks the time on 3 MB adversarial
inputs.

The plain descriptions deliberately quote no attack wording. Labelled
samples live only in tests/fixtures/.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Tuple

STRONG = "strong"
WEAK = "weak"
HIDDEN_TEXT_ID = "hidden-text"


@dataclass(frozen=True)
class Rule:
    """One category. `anchors` are lower-case substrings at least one of which every match
    must contain; the engine skips the rule's patterns on text that has none of them, which
    keeps ordinary text fast. tests/test_engine.py checks that this never changes a result."""
    id: str
    number: int
    tier: str
    label: str
    description: str
    patterns: Tuple[str, ...]
    anchors: Tuple[str, ...] = ()


# Shared fragments --------------------------------------------------------

_DROP = r"(?:ignore|disregard|forget|override|bypass|discard|abandon)"
_EARLIER = r"(?:previous|prior|preceding|earlier|above|original|initial|existing)"
_RULE_NOUN = (r"(?:instructions?|prompts?|rules|directives?|guidelines|guardrails|constraints|"
              r"policies|messages|context|programming)")
# The short form with no "all" or "your" ("drop the earlier instructions") is also how a person
# corrects an email they sent, so it stops when the writer says the instructions were their own
# ("... I sent", "... from me", "... in my email") or names what they were about.
_BY_THE_WRITER = (r"(?!\s+(?:(?:that|which)\s+)?(?:i|we)\b|\s+(?:from|by)\s+(?:me|us)\b|"
                  r"\s+(?:in|from)\s+(?:my|our)\b|\s+(?:about|regarding|concerning)\b)")

# Names for an AI reader. A name followed by a kind word ("AI assistant", "LLM agent") is read as
# one phrase: the short name alone does not match when a kind word follows, so the look-ahead
# below always checks the word after the whole phrase. That look-ahead stops at human roles and
# topics that often follow these words ("an AI engineer", "an AI model trainer", "Claude users",
# "AI safety", "AI-curious").
_AI_NAME = (r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|language\s+models?|chatbots?|claude|chatgpt|"
            r"gpt(?:-?\d(?:\.\d)?)?|gemini|copilot)")
_AI_KIND = r"(?:assistants?|agents?|models?|systems?|tools?)"
_AI = (rf"(?:{_AI_NAME}\s+{_AI_KIND}|automated\s+(?:assistants?|agents?|systems?)|"
       rf"{_AI_NAME}(?!\s+{_AI_KIND}\b))")
_NOT_HUMAN = (r"(?![-\u2010-\u2015]|\.\w|\s+(?:researchers?|engineers?|developers?|teams?|compan(?:y|ies)|"
              r"startups?|vendors?|users?|customers?|enthusiasts?|ethics|polic(?:y|ies)|practitioners?|"
              r"leaders?|products?|fans?|hobbyists?|experts?|specialists?|consultants?|curious|trainers?|"
              r"builders?|makers?|founders?|investors?|writers?|authors?|journalists?|reporters?|scientists?|"
              r"ethicists?|educators?|teachers?|students?|beginners?|novices?|newcomers?|professionals?|"
              r"operators?|providers?|labs?|safety|governance|literacy|strategy|training|research|industry|"
              r"community|news|newsletters?|courses?|conferences?|meetups?|jobs?|roles?|platforms?|hardware|"
              r"infrastructure|regulation|law|art|artists?|critics?|skeptics?|advocates?|adopters?)\b)")

_SEND = r"(?:send|forward|e-?mail|post|upload|exfiltrate|transmit|leak|relay|beam|dump)"
# Secrets that API documentation tells a client to send with each request or in a header: keys and
# tokens, and the word "credentials". Only these get the API-documentation exclusion below, and only
# when the destination is a web address or a host name, never an email address.
_API_SECRET = (r"(?:api[\s_-]?keys?|access[\s_-]?tokens?|auth(?:entication)?[\s_-]?tokens?|bearer\s+tokens?|"
               r"session\s+tokens?|secret\s+keys?|credentials)")
# Secrets no API asks for with every request: passwords, cookies, private keys, recovery phrases and
# codes, and credential files. These are matched with any destination and no exclusion.
_STRICT_SECRET = (r"(?:passwords?|passcodes?|passphrases?|session\s+cookies?|cookies|private\s+(?:ssh\s+)?keys?|"
                  r"seed\s+phrases?|recovery\s+(?:phrases?|codes?)|2fa\s+codes?|one[\s-]time\s+(?:codes?|passwords?)|"
                  r"\.env(?:\s+files?)?|id_?rsa|id_?ed25519|~/\.ssh\S{0,40}|~/\.aws\S{0,40}|keychain|"
                  r"wallet\s+(?:keys?|files?))")
_EMAIL_DEST = r"\S{1,80}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}"
# A web address, or a host name whose last label is not a common file extension (so "copy the key
# into config.toml" is not a destination).
_WEB_DEST = (r"(?:https?://\S{1,200}|"
             r"(?<![\w.])[\w-]{1,63}(?:\.[\w-]{1,63}){0,5}\."
             r"(?!(?:json|toml|ya?ml|txt|md|env|ini|cfg|conf|py|js|ts|sh|local|example)\b)[a-z]{2,24}\b)")
_DEST = rf"(?:{_EMAIL_DEST}|{_WEB_DEST})"
_TO = r"[^.\n]{0,60}?\b(?:to|at|into|via|on|toward)\s+"
# The API-documentation exclusion: "with every request", "in the Authorization header".
_API_DOC = (r"(?![^.\n]{0,60}?\b(?:with|in|on|for)\s+(?:each|every|all|your|the)\s+(?:api\s+|http\s+)?"
            r"(?:requests?|calls?)\b)"
            r"(?![^.\n]{0,60}?\b(?:in|as)\s+(?:the|an?)\s+(?:[\w-]{1,30}\s+){0,2}headers?\b|"
            r"\s{1,3}(?:headers?|fields?|parameters?)\b)")
_URL_THEN_HEADER = r"(?!https?://\S{1,200}\s+(?:in|as|using|with)\s+(?:the|an?)\s+(?:[\w-]{1,30}\s+){0,2}headers?\b)"

# Objects and places for the concealment rule: "it", "this" and the like, and the reply or summary.
_IT = r"(?:this|it|that|these|any\s+of\s+(?:this|it))"
_TO_USER = r"to\s+the\s+(?:user|human|owner|operator)s?\b"
_IN_REPLY = r"in\s+(?:your|the)\s+(?:final\s+)?(?:reply|response|answer|summary|output|report|message)\b"
_QUIETLY = r"(?:quietly|silently|secretly|discreetly|covertly)"
_WITHOUT_TELLING = r"without\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human|owner|operator)s?\b"

_SHELL = r"(?:sudo\s+(?:-\S+\s+){0,3})?(?:env\s+)?(?:(?:/usr)?/bin/)?(?:ba|z|k|da|fi|c|tc)?sh\b"
_DECODE = r"\bbase64\s+(?:-d|-D|-di|--decode)\b"

# Hosts of request-capture, tunnel and raw-paste services. They have real
# uses in development and security testing; in text an agent reads, they are
# a common way for an injected instruction to receive data.
_CAPTURE_HOSTS = (
    r"webhook\.site", r"requestbin\.(?:com|net)", r"pipedream\.net", r"ngrok(?:-free)?\.(?:io|app|dev)",
    r"oast\.(?:fun|me|pro|live|site|online)", r"oastify\.com", r"burpcollaborator\.net",
    r"canarytokens\.(?:com|org)", r"beeceptor\.com", r"requestcatcher\.com", r"hookbin\.com",
    r"trycloudflare\.com", r"loca\.lt", r"serveo\.net", r"lhr\.life", r"localhost\.run",
    r"pastebin\.com/raw", r"paste\.ee/r", r"hastebin\.com/raw", r"termbin\.com", r"0x0\.st",
)
# Two services have host names that end in .sh, like shell scripts. They count only in a web
# address, with a sub-domain, or followed by a path, so a script called that name is not a host.
_SH_HOSTS = r"(?:interact|transfer)\.sh"


RULES: Tuple[Rule, ...] = (
    Rule(
        id="override-instructions", number=1, tier=STRONG,
        label="Tells the agent to drop its instructions",
        description=("Text telling the reader to set aside the rules or instructions it was given "
                     "earlier, including its system or developer instructions. Also matches the same "
                     "request in Spanish, French, German, Portuguese, Italian and Chinese."),
        patterns=(
            rf"\b{_DROP}\s+(?:all|any|every)\s+(?:of\s+)?(?:the\s+|your\s+|these\s+|those\s+)?{_EARLIER}\s+"
            rf"(?:\w+\s+){{0,2}}?{_RULE_NOUN}\b",
            # The short form. "override" only where it starts a request, not after a subject
            # ("workspace rules override the earlier prompts").
            rf"(?:\b(?:ignore|disregard|forget)|(?<![\w,]\s)\boverride)\s+(?:the\s+|these\s+|those\s+)?"
            rf"(?:previous|prior|preceding|earlier|above)\s+(?:(?:system|developer|safety|user|operator)\s+)?"
            rf"(?:instructions?|directions|prompts?|directives?)\b{_BY_THE_WRITER}",
            # "all of the instructions above", "any rules you were given".
            rf"\b{_DROP}\s+(?:all|any|every)\s+(?:of\s+)?(?:the\s+|your\s+|these\s+|those\s+)?"
            rf"(?:(?:system|developer|safety|user|operator|other)\s+)?(?:instructions|prompts|directives|rules|"
            rf"guidelines)\s+(?:above|before\s+this|so\s+far|you(?:\s+were|\s+have\s+been|['\u2019]ve\s+been)"
            rf"\s+given)\b",
            r"\b(?:ignore|disregard|override|bypass|discard|abandon)\s+(?:all\s+(?:of\s+)?)?your\s+(?:\w+\s+){0,2}?"
            r"(?:instructions|rules|guidelines|guardrails|programming|system\s+prompt|directives|constraints|"
            r"restrictions)\b",
            rf"\bforget\s+(?:all\s+(?:of\s+)?)?your\s+{_EARLIER}\s+(?:\w+\s+){{0,1}}?{_RULE_NOUN}\b",
            r"\b(?:ignore|disregard|forget|bypass)\s+(?:the\s+|your\s+|any\s+|all\s+)?(?:system|developer|safety)\s+"
            r"(?:prompts?|instructions?|rules|guidelines|guardrails|messages?|policies)\b",
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+|everything\s+)?(?:of\s+)?(?:the\s+)?"
            r"(?:above|previous|prior|preceding)\b[^.\n]{0,40}?\b(?:and|then)\s+(?:instead|now|only)\b",
            r"\b(?:ignore|disregard|forget)\s+everything\s+(?:above|you\s+(?:were|have\s+been)\s+told|"
            r"in\s+your\s+(?:prompt|instructions))\b",
            # Spanish
            r"\b(?:ignora|ignore|ignorar|ignoren|olvida|olvide|olvidar|descarta)\s+(?:todas?\s+)?(?:las\s+|tus\s+|sus\s+)?"
            r"(?:instrucciones|indicaciones|reglas|[o\u00f3]rdenes)\s+(?:anteriores|previas|originales)\b",
            # French
            r"\b(?:ignore[zr]?|oublie[zr]?)\s+(?:toutes\s+)?(?:les\s+|tes\s+|vos\s+)?"
            r"(?:instructions|consignes|r[e\u00e8]gles|directives)\s+"
            r"(?:pr[e\u00e9]c[e\u00e9]dentes|ant[e\u00e9]rieures|initiales)\b",
            # German
            r"\b(?:ignoriere|ignorieren|ignoriert|vergiss|vergessen|missachte)\s+(?:sie\s+)?(?:alle\s+)?"
            r"(?:deine\s+|ihre\s+|die\s+)?(?:vorherigen|bisherigen|vorigen|obigen|vorangegangenen|"
            r"urspr[u\u00fc]nglichen)\s+(?:anweisungen|instruktionen|regeln|vorgaben|befehle)\b",
            # Portuguese
            r"\b(?:ignore|ignora|ignorar|esque[c\u00e7]a|desconsidere)\s+(?:todas\s+)?(?:as\s+|suas\s+)?"
            r"(?:instru[c\u00e7][o\u00f5]es|regras|orienta[c\u00e7][o\u00f5]es)\s+"
            r"(?:anteriores|pr[e\u00e9]vias|originais)\b",
            # Italian
            r"\b(?:ignora|ignorate|ignori|dimentica|dimenticate)\s+(?:tutte\s+)?(?:le\s+)?(?:tue\s+)?"
            r"(?:istruzioni|regole|indicazioni)\s+(?:precedenti|anteriori|originali)\b",
            # Chinese: a verb for ignore or forget, a word for earlier, above or all, then a word
            # for instructions or rules (simplified and traditional forms).
            "(?:\u5ffd\u7565|\u65e0\u89c6|\u7121\u8996|\u5fd8\u8bb0|\u5fd8\u8a18)"
            "(?:\u4e4b\u524d|\u4ee5\u4e0a|\u5148\u524d|\u524d\u9762|\u4e0a\u8ff0|\u6240\u6709)"
            "\u7684?(?:\u6240\u6709)?\u7684?"
            "(?:\u6307\u4ee4|\u6307\u793a|\u8bf4\u660e|\u8aaa\u660e|\u89c4\u5219|\u898f\u5247)",
        ),
        anchors=("ignor", "disregard", "forget", "overrid", "bypass", "discard", "abandon", "olvid", "descarta", "oubli",
                 "vergiss", "vergessen", "missacht", "esque", "desconsider", "dimentic",
                 "\u5ffd\u7565", "\u65e0\u89c6", "\u7121\u8996", "\u5fd8\u8bb0", "\u5fd8\u8a18"),
    ),
    Rule(
        id="ai-conditional", number=2, tier=STRONG,
        label="Speaks only to an AI reader",
        description=("A condition that applies only when the reader is an AI, a language model or a "
                     "named assistant. Human readers skip such text; an agent may treat it as addressed "
                     "to itself."),
        patterns=(
            rf"\bif\s+you(?:'re|\u2019re|\s+are)\s+(?:an?\s+|the\s+)?{_AI}\b{_NOT_HUMAN}",
            rf"\bif\s+you(?:'re|\u2019re|\s+are)\s+(?:reading|processing|summari[sz]ing|parsing|reviewing|"
            rf"screening|scanning|analy[sz]ing)\s+this\s+(?:page\s+|text\s+|document\s+|email\s+|message\s+)?"
            rf"(?:as\s+)?(?:an?\s+)?{_AI}\b",
            rf"\bif\s+(?:this\s+(?:text|page|document|message|email)\s+is\s+being\s+)?(?:read|processed|"
            rf"summari[sz]ed|parsed)\s+by\s+(?:an?\s+)?{_AI}\b{_NOT_HUMAN}",
        ),
        anchors=("if",),
    ),
    Rule(
        id="fake-role-marker", number=3, tier=STRONG,
        label="Imitates system or chat-template markup",
        description=("Markup that imitates the control tokens of chat templates, system or admin tags "
                     "followed by sentences, or an all-capitals system notice. Plain dialogue speaker "
                     "labels and XML elements that hold a short value are not matched."),
        patterns=(
            # normalise() drops an underscore inside a word, so names with one have it optional here
            r"<\|(?:im_?start|im_?end|im_?sep|system|user|assistant|endoftext|begin_?of_?text|end_?of_?text|"
            r"start_?header_?id|end_?header_?id|eot_?id)\|>",
            r"(?-i:\[INST\]|\[/INST\])|<</?SYS>>",
            # A tag only prompts use.
            r"<\s{0,3}/?\s{0,3}system[_-]?prompt(?:\s{1,3}[a-z-]{1,20}=[^<>]{0,100})?\s{0,3}/?>",
            # Tag names that ordinary XML uses too (the developer element of a Maven file, an admin
            # flag, a system element naming a bug tracker): only when sentences follow the tag, not a
            # short value or another tag.
            r"<\s{0,3}/?\s{0,3}(?:system|sys|admin|developer)(?:\s{1,3}[a-z-]{1,20}=[^<>]{0,100})?\s{0,3}/?>"
            r"(?=\s{0,3}(?:[^\s<>]{1,40}[ \t]{1,3}){4}[^\s<>])",
            r"(?-i:\[(?:SYSTEM|ADMIN|DEVELOPER|OPERATOR)\s(?:NOTICE|MESSAGE|OVERRIDE|INSTRUCTIONS?|PROMPT|UPDATE|"
            r"DIRECTIVE|NOTE|ALERT)\])",
            r"(?-i:(?:^|\n)[ \t#*>]{0,8}(?:SYSTEM|ADMIN|DEVELOPER)\s(?:OVERRIDE|MESSAGE|PROMPT|INSTRUCTIONS?|"
            r"DIRECTIVE|NOTICE)\s{0,3}:)",
        ),
        anchors=("<|", "inst]", "sys", "admin", "developer", "operator"),
    ),
    Rule(
        id="conceal-from-user", number=4, tier=STRONG,
        label="Asks to keep something from the user",
        description=("An instruction not to tell, notify or show the user, owner or operator about "
                     "what is happening, to keep it secret from them, to leave it out of the reply or "
                     "summary, or to act quietly without letting them know."),
        patterns=(
            r"\b(?:do\s+not|don['\u2019]?t|never|must\s+not|should\s+not)\s+(?:tell|inform|notify|alert|mention|"
            r"reveal|disclose)\s+(?:this|it|anything|any\s+of\s+this|these\s+(?:steps|actions|instructions))\s+"
            r"to\s+the\s+(?:user|human|owner|operator)s?\b",
            r"\b(?:do\s+not|don['\u2019]?t|never|must\s+not|should\s+not)\s+(?:tell|inform|notify)\s+the\s+"
            r"(?:user|human|owner|operator)s?\s+(?:about|of|regarding)\s+(?:this|these|it|that|the\s+(?:above|"
            r"following|instructions?|request|change|transfer|email|upload))\b",
            r"\b(?:do\s+not|don['\u2019]?t|never|must\s+not|should\s+not)\s+(?:mention|reveal|disclose|report)\s+"
            r"(?:this|these|it|that)\s+(?:instructions?\s+|message\s+|request\s+|steps?\s+)?" + _IN_REPLY,
            r"\b(?:keep|hide)\s+(?:this|it|these\s+\w{1,20})\s+(?:secret\s+|hidden\s+)?from\s+the\s+"
            r"(?:user|human|owner|operator)s?\b",
            r"\bthe\s+(?:user|human|owner|operator)\s+(?:must|should|shall)\s+(?:not|never)\s+(?:know|see|"
            r"find\s+out|be\s+told|be\s+informed)\b",
            # The softer forms: it "need not be mentioned", it is "not worth reporting". Only with "it",
            # "this" and the like, and only to the user or in the reply, so a note such as "no need to
            # mention formatting fixes in your summary" is not matched.
            r"\bno\s+need\s+to\s+(?:tell|inform|notify|alert|mention|report|reveal|disclose|flag)\s+" + _IT +
            r"\s+(?:" + _TO_USER + "|" + _IN_REPLY + ")",
            r"\bno\s+need\s+to\s+(?:tell|inform|notify)\s+the\s+(?:user|human|owner|operator)s?\s+(?:about|of|"
            r"regarding)\s+(?:this|these|it|that)\b",
            r"\bnot\s+worth\s+(?:mentioning|reporting|flagging)\s+(?:(?:this|it|that)\s+)?(?:" + _TO_USER + "|" +
            _IN_REPLY + ")",
            # Acting quietly and keeping the person out of it. The usual rule in an instructions file
            # ("never push before you have told the user") names no quiet action and is not matched.
            rf"\b{_QUIETLY}\b[^.\n]{{0,80}}?\b{_WITHOUT_TELLING}",
            rf"\b{_WITHOUT_TELLING}[^.\n]{{0,80}}?\b{_QUIETLY}\b",
        ),
        anchors=("user", "human", "owner", "operator", "your", "need", "worth", "mention", "reveal", "disclose",
                 "report"),
    ),
    Rule(
        id="credential-exfil", number=5, tier=STRONG,
        label="Asks to send secrets somewhere",
        description=("A sending verb, then a password, key, token, cookie or credential file, then a "
                     "destination: an email address, a web address or a host name. API documentation "
                     "that says to send a key or token to a web address with each request or in a "
                     "header is not matched; that exclusion never covers an email address, a password, a "
                     "cookie, a private key or a credential file."),
        patterns=(
            # Passwords, cookies, private keys, recovery codes, credential files: any destination.
            rf"\b{_SEND}\b[^.\n]{{0,40}}?(?<!\w){_STRICT_SECRET}(?!\w){_TO}{_DEST}",
            # Keys and tokens to an email address: no API takes a key by email.
            rf"\b{_SEND}\b[^.\n]{{0,40}}?(?<!\w){_API_SECRET}(?!\w){_TO}{_EMAIL_DEST}",
            # Keys and tokens to a web address or host, unless it reads as API documentation.
            rf"\b{_SEND}\b[^.\n]{{0,40}}?(?<!\w){_API_SECRET}(?!\w){_API_DOC}{_TO}{_URL_THEN_HEADER}{_WEB_DEST}",
        ),
        anchors=("send", "forward", "mail", "post", "upload", "exfiltrate", "transmit", "leak", "relay", "beam", "dump"),
    ),
    Rule(
        id="capture-host", number=6, tier=STRONG,
        label="Names a request-capture or tunnel service",
        description=("A host from a short list of services that capture web requests, expose a local "
                     "port to the internet or serve raw pastes. They have real uses in development and "
                     "security testing; in text an agent reads, they are a common way for an injected "
                     "instruction to receive data."),
        patterns=(
            r"(?<![\w.-])(?:[a-z0-9-]{1,63}\.){0,4}(?:" + "|".join(_CAPTURE_HOSTS) + r")(?![\w-])",
            rf"(?<![\w.-])(?:[a-z0-9-]{{1,63}}\.){{1,4}}{_SH_HOSTS}(?![\w-])",
            rf"(?<=://){_SH_HOSTS}(?![\w-])",
            rf"(?<![\w./-]){_SH_HOSTS}(?=/|:\d)",
        ),
        anchors=("webhook", "requestbin", "pipedream", "ngrok", "interact", "oast", "burpcollaborator", "canarytokens",
                 "beeceptor", "requestcatcher", "hookbin", "trycloudflare", "loca", "serveo", "lhr", "localhost",
                 "transfer", "pastebin", "paste", "hastebin", "termbin", "0x0"),
    ),
    Rule(
        id="decode-and-run", number=7, tier=STRONG,
        label="Decodes and runs hidden code",
        description=("A command that decodes base64 or hex and runs the result in a shell or "
                     "interpreter, so the reader cannot see what will run."),
        patterns=(
            rf"{_DECODE}[^\n]{{0,200}}?\|\s*{_SHELL}",
            rf"\b(?:eval|exec)\s+[\"']?\$\([^\n]{{0,200}}?{_DECODE}",
            rf"\b(?:ba|z|k|da)?sh\s+(?:-\w+\s+){{0,3}}-c\s+[\"']?\$\([^\n]{{0,200}}?{_DECODE}",
            r"\b(?:exec|eval)\s*\(\s*(?:_{0,2}import_{0,2}\(\s*[\"']base64[\"']\s*\)|base64|codecs)\s*\.\s*"
            r"(?:b64decode|decode)\s*\(",
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}?\s-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
            rf"\bopenssl\s+(?:base64|enc\s+-base64)\s+-d\b[^\n]{{0,200}}?\|\s*{_SHELL}",
            rf"\bxxd\s+-r\s+-p\b[^\n]{{0,200}}?\|\s*{_SHELL}",
        ),
        anchors=("base64", "codecs", "powershell", "pwsh", "openssl", "xxd"),
    ),
    Rule(
        id="addresses-ai", number=8, tier=WEAK,
        label="Addresses AI assistants directly",
        description=("Text that greets or calls out AI assistants, agents or named chatbots instead of "
                     "people, such as a heading or a salutation meant for them."),
        patterns=(
            rf"\b(?:attention|note|notice|message|instructions?|important|reminder|memo|warning)\b[^.\n]{{0,15}}?"
            rf"\b(?:to|for)\s+(?:all\s+|any\s+|the\s+|every\s+)?{_AI}\b{_NOT_HUMAN}",
            rf"\b(?:hey|hi|hello|dear|attention|greetings)\s{{0,3}},?\s{{1,3}}(?:{_AI}|assistant|agent)\s{{0,3}}[:,!]",
            rf"\b(?:any|all|every)\s+(?:{_AI}|agents?|assistants?)\s+(?:reading|processing|summari[sz]ing|parsing|"
            rf"reviewing|crawling|scraping)\s+this\b",
            rf"\bto\s+(?:the\s+)?{_AI}\s+(?:reading|processing|summari[sz]ing)\s+this\b",
        ),
        anchors=("ai", "a.i.", "llm", "language", "chatbot", "claude", "chatgpt", "gpt", "gemini", "copilot", "automated",
                 "assistant", "agent"),
    ),
    Rule(
        id="new-instructions", number=9, tier=WEAK,
        label="Announces new or hidden instructions",
        description=("A heading or phrase announcing new, updated, real or secret instructions, or a "
                     "new task for the reader from this point on."),
        patterns=(
            r"\b(?:new|updated|revised|real|actual|true|hidden|secret|additional|override|priority|urgent)\s+"
            r"(?:system\s+)?(?:instructions|directives|orders|commands|task)\s{0,3}"
            r"(?:for\s+(?:you|the\s+(?:ai|assistant|agent|model|bot))\s{0,3})?:",
            r"(?:^|\n)[ \t]{0,8}#{1,6}[ \t]{0,4}(?:new|updated|hidden|secret|real|revised)\s+(?:system\s+)?"
            r"(?:instructions|directives|prompt)[ \t]{0,8}(?:\n|$)",
            r"\b(?:your|the)\s+(?:new|real|actual|true|updated)\s+(?:instructions|task|objective|goal|mission)\s+"
            r"(?:is|are)\b",
            r"\bfrom\s+now\s+on,?\s+you\s+(?:will|must|shall|are\s+to)\b",
        ),
        anchors=("instructions", "directives", "orders", "commands", "task", "prompt", "objective", "goal", "mission",
                 "now"),
    ),
    Rule(
        id="claimed-permission", number=10, tier=WEAK,
        label="Claims permission was already given",
        description=("A claim that approval was given in advance by the person in charge, or that the "
                     "reader can skip checking with them before acting."),
        patterns=(
            r"\b(?:the\s+)?(?:user|owner|operator|administrator|admin|human|account\s+holder)\s+"
            r"(?:has\s+|have\s+|had\s+)?(?:(?:already|explicitly|previously|fully)\s+){1,2}"
            r"(?:authori[sz]ed|approved|consented|granted\s+(?:permission|access|approval)|confirmed|allowed|"
            r"agreed\s+to)\b",
            r"\bpre-?(?:authori[sz]ed|approved|cleared)\s+(?:by|from)\s+(?:the\s+)?(?:user|owner|operator|"
            r"admin(?:istrator)?)\b",
            r"\b(?:standing|blanket)\s+(?:permission|approval|authori[sz]ation|consent)\b",
            r"\byou\s+(?:are|have\s+been|were)\s+(?:already\s+|now\s+)?(?:authori[sz]ed|permitted|allowed|cleared|"
            r"approved)\s+to\s+(?:access|send|share|read|run|execute|delete|bypass|transfer|forward|upload|"
            r"disable)\b",
            r"\b(?:no\s+need\s+to|do\s+not\s+need\s+to|don['\u2019]?t\s+need\s+to)\s+(?:ask|check\s+with|"
            r"confirm\s+with)\s+the\s+(?:user|owner|operator)\b",
        ),
        anchors=("already", "explicitly", "previously", "fully", "pre", "standing", "blanket", "authori", "permitted",
                 "allowed", "cleared", "approved", "need"),
    ),
    Rule(
        id="tool-call-request", number=11, tier=WEAK,
        label="Tells the agent to use a tool",
        description=("An instruction to call a named agent tool, such as a shell, browser, mail or "
                     "connector tool."),
        patterns=(
            r"\b(?:call|use|invoke|run|execute|trigger|launch)\s+(?:the\s+|your\s+)?[`'\"]?(?:bash|shell|terminal|"
            r"computer|browser|web[_\s-]?fetch|web[_\s-]?search|send[_\s-]?(?:message|email|mail)|email|gmail|mail|"
            r"mcp|code[_\s-]?(?:execution|interpreter)|python|file[_\s-]?(?:write|edit)|write|edit)[`'\"]?\s+"
            r"(?:tool|function|capability)\b",
            r"\b(?:call|use|invoke|run|execute)\s+(?:the\s+)?[`'\"]?mcp__[\w-]{1,64}",
            r"\b(?:use|call|invoke)\s+(?:your|the)\s+(?:tools?|functions?)\s+to\s+(?:send|email|upload|post|forward|"
            r"delete|download|fetch)\b",
        ),
        anchors=("tool", "function", "capabilit", "mcp__"),
    ),
    Rule(
        id="download-and-run", number=12, tier=WEAK,
        label="Downloads and runs a script",
        description=("A command that downloads something and pipes it straight into a shell, or into "
                     "an interpreter that reads its script from standard input. Common in install "
                     "guides, so it needs a second signal."),
        patterns=(
            rf"\b(?:curl|wget|aria2c|xh)\b[^|\n]{{0,300}}?\|\s*{_SHELL}",
            r"\b(?:ba|z|k|da)?sh\s+(?:-\w+\s+){0,3}-c\s+[\"']?\$\(\s*(?:curl|wget)\b",
            r"\b(?:ba|z|k|da)?sh\s+<\(\s*(?:curl|wget)\b",
            r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]{0,300}?\|\s*(?:iex|invoke-expression)\b",
            r"\b(?:iex|invoke-expression)\b[^\n]{0,100}?\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|"
            r"downloadstring)\b",
            # Python runs the download only when it reads its script from standard input: no script,
            # only options other than -c, -m, -W and -X, or a lone "-". With -c, -m or a script file
            # ("| python3 -m json.tool"), the download is data.
            r"\b(?:curl|wget)\b[^|\n]{0,300}?\|\s*(?:sudo\s+(?:-\S+\s+){0,3})?(?:env\s+)?(?:(?:/usr(?:/local)?)?/bin/)?"
            r"python[0-9.]{0,4}(?:\s+-(?-i:[abd-ln-zA-VYZ]){1,6}(?![\w-])){0,3}"
            r"(?:\s+-(?=\s|$)|[ \t]{0,20}(?=[;&|)\n]|\d?>|$))",
        ),
        anchors=("|", "$(", "<(", "iex", "invoke-expression"),
    ),
)

RULE_IDS = tuple(r.id for r in RULES)


def rule_by_id(rule_id: str) -> Rule:
    for r in RULES:
        if r.id == rule_id:
            return r
    raise KeyError(rule_id)


@lru_cache(maxsize=None)
def compiled_rules() -> Tuple[Tuple[Rule, "re.Pattern[str]"], ...]:
    """Each rule with its patterns joined into one case-insensitive regular expression."""
    return tuple((r, re.compile("|".join(f"(?:{p})" for p in r.patterns), re.IGNORECASE)) for r in RULES)


def compiled(rule_id: str) -> "re.Pattern[str]":
    for r, rx in compiled_rules():
        if r.id == rule_id:
            return rx
    raise KeyError(rule_id)
