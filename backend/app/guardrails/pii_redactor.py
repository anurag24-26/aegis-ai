import re
from dataclasses import dataclass, field

from app.guardrails.normalize import normalize_text


@dataclass
class RedactionResult:
    redacted_text: str
    entities_found: list[str] = field(default_factory=list)
    redaction_count: int = 0
    mapping: dict[str, str] = field(default_factory=dict)


def luhn_check(card_number: str) -> bool:
    """Validate credit card numbers using the Luhn checksum algorithm."""
    digits = [int(d) for d in re.sub(r"\D", "", card_number)]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


# Lookarounds instead of \b: keys ending in '-' or '_' broke the old \b boundary.
_KEY_START = r"(?<![A-Za-z0-9_\-])"
_KEY_END = r"(?![A-Za-z0-9_\-])"

# Order matters: secrets first, then longer numeric patterns before shorter ones.
PII_RULES: list[tuple[str, re.Pattern]] = [
    ("API_KEY", re.compile(
        _KEY_START + r"(?:"
        r"AIza[0-9A-Za-z\-_]{35}"
        r"|sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}"
        r"|gsk_[A-Za-z0-9]{20,}"
        r"|gh[pousr]_[A-Za-z0-9]{36,}"
        r"|github_pat_[A-Za-z0-9_]{22,}"
        r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
        r"|rzp_(?:live|test)_[A-Za-z0-9]{14,}"
        r"|xox[abprs]-[A-Za-z0-9\-]{10,}"
        r"|hf_[A-Za-z0-9]{30,}"
        r")" + _KEY_END)),
    ("DB_URI", re.compile(r"(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^\s\"'<>]+", re.I)),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    # 13-19 digits, separators only *between* digits (old pattern swallowed a trailing space)
    ("CREDIT_CARD", re.compile(r"(?<!\d)\d(?:[ \-]?\d){12,18}(?!\d)")),
    ("AADHAAR", re.compile(r"(?<!\d)[2-9][0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}(?!\d)")),
    # +91 / 91 / 0 prefixes, and the common 5-5 split: 98765 43210 / 98765-43210
    ("PHONE", re.compile(r"(?<![\d+])(?:(?:\+?91|0)[\-\s]?)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)")),
]


def redact_pii(text: str) -> RedactionResult:
    # Fullwidth digits / zero-width splits ("98765\u200b43210") would otherwise bypass every rule
    redacted = normalize_text(text)
    entities_found: list[str] = []
    mapping: dict[str, str] = {}
    counters: dict[str, int] = {}

    for label, pattern in PII_RULES:
        def _replace(match: re.Match, lbl: str = label) -> str:
            raw_val = match.group(0)
            if lbl == "CREDIT_CARD" and not luhn_check(raw_val):
                return raw_val
            counters[lbl] = counters.get(lbl, 0) + 1
            tag = f"[{lbl}_{counters[lbl]}]"
            mapping[tag] = raw_val
            if lbl not in entities_found:
                entities_found.append(lbl)
            return tag

        redacted = pattern.sub(_replace, redacted)

    return RedactionResult(
        redacted_text=redacted,
        entities_found=entities_found,
        redaction_count=len(mapping),
        mapping=mapping,
    )
