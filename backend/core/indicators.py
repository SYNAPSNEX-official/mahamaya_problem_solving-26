"""Transparent, rule-based message indicators and simple URL analysis.

Everything in this module is an *indicator* for human review, never a
definitive classification. Rule lists are plain module-level constants so they
can be tuned without touching the rest of the analysis engine.
"""

import ipaddress
import re
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Configurable rule sets
# Each rule: subcategory, human label, review weight, regex patterns.
# ---------------------------------------------------------------------------

BULLYING_RULES = [
    {
        "subcategory": "insult",
        "label": "Hostile insult",
        "weight": 1,
        "patterns": [
            r"\bstupid\b", r"\bidiot\b", r"\bworthless\b", r"\bloser\b",
            r"\bpathetic\b", r"\buseless\b", r"\btrash\b", r"\bdumb\b",
            r"\bugly\b", r"\bfreak\b",
        ],
    },
    {
        "subcategory": "aggressive_language",
        "label": "Aggressive language",
        "weight": 1,
        "patterns": [
            r"\bshut up\b", r"\bnobody wants you\b", r"\bnobody cares\b",
            r"\bgo away\b", r"\bhate you\b", r"\beveryone hates you\b",
            r"\bstop posting\b", r"\bdelete your account\b",
        ],
    },
    {
        "subcategory": "intimidation",
        "label": "Intimidating language",
        "weight": 2,
        "patterns": [
            r"\bor else\b", r"\byou'?ll regret\b", r"\byou'?d better\b",
            r"\bwatch your back\b", r"\bkeep quiet\b", r"\bdon'?t say a word\b",
            r"\bkeep talking\b",
        ],
    },
    {
        "subcategory": "threat",
        "label": "Threatening language",
        "weight": 3,
        "patterns": [
            r"\bi will find you\b", r"\bi'?ll find you\b",
            r"\bi will hurt you\b", r"\bmake you pay\b",
            r"\byou are dead\b", r"\byou'?re dead\b",
            r"\bdestroy you\b", r"\bi will (kill|beat) you\b",
        ],
    },
]

SCAM_RULES = [
    {
        "subcategory": "urgency",
        "label": "Urgency or pressure",
        "weight": 1,
        "patterns": [
            r"\burgent\b", r"\bimmediately\b", r"\bact now\b",
            r"\blast chance\b", r"\bfinal notice\b", r"\bexpires today\b",
            r"\bwithin \d+ (hours?|minutes?|days?)\b",
            r"\baccount will be suspended\b",
            r"\baccount has been (suspended|compromised|locked)\b",
            r"\baccess will be lost\b",
        ],
    },
    {
        "subcategory": "credentials",
        "label": "Requests credentials or sensitive data",
        "weight": 2,
        "patterns": [
            r"\b(send|share|enter|confirm|verify|provide|update)\b.{0,30}"
            r"\b(password|passcode|pin|otp|one-?time code|security code|"
            r"credit card|bank details|login credentials)\b",
            r"\bverify your (account|identity|login)\b",
            r"\blogin credentials\b",
            r"\bclick\b.{0,30}\b(verify|login|sign in)\b",
        ],
    },
    {
        "subcategory": "payment",
        "label": "Payment or transfer request",
        "weight": 2,
        "patterns": [
            r"\bgift cards?\b", r"\bwire transfer\b", r"\bsend money\b",
            r"\bprocessing fee\b", r"\bpay a fee\b", r"\bbitcoin\b",
            r"\bcrypto(currency)?\b", r"\busdt\b", r"\bpayment details\b",
            r"\bbank transfer\b",
        ],
    },
    {
        "subcategory": "impersonation",
        "label": "Possible impersonation language",
        "weight": 2,
        "patterns": [
            r"\bthis is your bank\b", r"\bofficial support\b",
            r"\baccount security team\b", r"\bsecurity team\b",
            r"\bmicrosoft support\b", r"\bpaypal support\b",
            r"\badmin team\b", r"\bwe detected unusual activity\b",
            r"\bfrom (the )?support team\b",
        ],
    },
    {
        "subcategory": "unrealistic_reward",
        "label": "Unrealistic reward or prize",
        "weight": 1,
        "patterns": [
            r"\byou have won\b", r"\byou'?ve won\b",
            r"\bclaim your (prize|reward)\b", r"\bfree gift\b",
            r"\blottery\b", r"\binheritance\b", r"\bguaranteed returns\b",
            r"\bdouble your money\b", r"\bjackpot\b",
        ],
    },
    {
        "subcategory": "move_channel",
        "label": "Request to move to another channel",
        "weight": 1,
        "patterns": [
            r"\b(message|contact|add|dm|text|reach) me (on|via)\b.{0,20}"
            r"\b(whatsapp|telegram|signal|wechat)\b",
            r"\bmove (the conversation )?to (whatsapp|telegram|signal)\b",
            r"\bwhatsapp me\b", r"\btelegram me\b",
        ],
    },
]

# URL indicators -------------------------------------------------------------

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy",
    "is.gd", "shorturl.at", "tiny.cc", "ow.ly", "buff.ly", "rebrand.ly",
    "lnkd.in", "s.id",
}
CREDENTIAL_URL_TERMS = (
    "login", "verify", "secure", "account", "update", "password",
    "wallet", "confirm", "signin", "sign-in", "auth",
)

URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

URL_SIGNAL_LABELS = {
    "shortener": "URL shortener domain",
    "ip_literal": "IP-address host instead of a domain name",
    "punycode": "Punycode / lookalike-style domain",
    "userinfo": "Embedded credentials or '@' in URL",
    "lookalike": "Unusually nested or hyphenated domain",
    "credential_path": "Credential-themed URL path",
    "insecure_http": "Unencrypted HTTP link",
}


def _compile_rules(rules):
    compiled = []
    for rule in rules:
        compiled.append(
            {
                **rule,
                "compiled": [re.compile(p, re.IGNORECASE) for p in rule["patterns"]],
            }
        )
    return compiled


_BULLYING_COMPILED = _compile_rules(BULLYING_RULES)
_SCAM_COMPILED = _compile_rules(SCAM_RULES)


def _match_rules(text, rules, category):
    indicators = []
    for rule in rules:
        matched = []
        for pattern in rule["compiled"]:
            for match in pattern.finditer(text):
                phrase = re.sub(r"\s+", " ", match.group(0).strip().lower())
                if phrase not in matched:
                    matched.append(phrase)
        if matched:
            indicators.append(
                {
                    "category": category,
                    "subcategory": rule["subcategory"],
                    "label": rule["label"],
                    "matched": matched,
                    "weight": rule["weight"],
                }
            )
    return indicators


def extract_urls(text, extra_url=""):
    """Extract unique URLs from message text and the optional url field."""
    found = []
    for candidate in URL_EXTRACT_RE.findall(text or ""):
        found.append(candidate)
    extra = (extra_url or "").strip()
    if extra:
        found.append(extra)

    cleaned = []
    for url in found:
        url = url.rstrip(".,);:!?\"'")
        if url and url not in cleaned:
            cleaned.append(url)
    return cleaned


def analyse_url(url):
    """Return simple, explainable signals for a single URL."""
    parsed_text = url if "://" in url else "//" + url
    try:
        parsed = urlparse(parsed_text)
    except ValueError:
        parsed = None

    signals = []
    host = (parsed.hostname or "").lower() if parsed else ""
    path_and_query = ((parsed.path or "") + "?" + (parsed.query or "")).lower() if parsed else ""

    if parsed and parsed.scheme == "http":
        signals.append("insecure_http")

    if host:
        try:
            ipaddress.ip_address(host)
            signals.append("ip_literal")
        except ValueError:
            pass

        bare_host = host[4:] if host.startswith("www.") else host
        if bare_host in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS:
            signals.append("shortener")
        if any(label.startswith("xn--") for label in host.split(".")):
            signals.append("punycode")
        labels = bare_host.split(".")
        if len(labels) >= 4 or sum(1 for part in labels[:-1] if "-" in part) >= 2:
            signals.append("lookalike")

    if parsed and parsed.username:
        signals.append("userinfo")

    if any(term in path_and_query for term in CREDENTIAL_URL_TERMS):
        signals.append("credential_path")

    try:
        domain = (parsed.hostname or "").lower() if parsed else ""
    except ValueError:
        domain = ""

    return {
        "url": url,
        "domain": domain,
        "signals": [
            {"code": code, "label": URL_SIGNAL_LABELS.get(code, code)}
            for code in signals
        ],
        "suspicious": any(code != "insecure_http" for code in signals),
    }


def analyse_message(message, url=""):
    """Run all message-level rules and URL analysis for one event."""
    text = message or ""
    bullying = _match_rules(text, _BULLYING_COMPILED, "cyberbullying")
    scam = _match_rules(text, _SCAM_COMPILED, "scam")
    url_analysis = [analyse_url(u) for u in extract_urls(text, url)]
    return {
        "bullying_indicators": bullying,
        "scam_indicators": scam,
        "url_analysis": url_analysis,
    }
