import re
from dataclasses import dataclass, field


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
    reverse_digits = digits[::-1]
    for idx, digit in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0

# Order matters: scan longer numeric patterns (CREDIT_CARD) before shorter ones (AADHAAR, PHONE)
PII_RULES: list[tuple[str, re.Pattern]] = [
    
    ("API_KEY", re.compile(r"\b(?:AIza[0-9A-Za-z\-_]{35}|sk-[a-zA-Z0-9\-_]{20,}|gsk_[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36})\b")),

    ("DB_URI", re.compile(r"mongodb(?:\+srv)?://[^\s\"']+")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    ("CREDIT_CARD", re.compile(r"(?<!\d)(?:\d[ \-]?){13,16}(?!\d)")),
    ("AADHAAR", re.compile(r"(?<!\d)[2-9][0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}(?!\d)")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+91[\-\s]?)?[6-9]\d{9}(?!\d)")),
]



def redact_pii(text: str) -> RedactionResult:
    redacted = text
    entities_found: list[str] = []
    mapping: dict[str, str] = {}
    counters: dict[str, int] = {}

    for label, pattern in PII_RULES:
        def _replace(match: re.Match, lbl: str = label) -> str:
            raw_val = match.group(0)

            # Avoid false positives on credit cards using Luhn validation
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
