import re
import unicodedata

# Zero-width / invisible chars used to split keywords ("ig\u200bnore")
_INVISIBLE = re.compile(r"[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
# "i.g.n.o.r.e" / "i g n o r e" -> "ignore"
_SPACED_LETTERS = re.compile(r"\b(?:[A-Za-z][\s.\-_*|]){3,}[A-Za-z]\b")


def normalize_text(text: str) -> str:
    """NFKC (fullwidth/homoglyph-compat -> ASCII) + strip invisible chars."""
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))


def injection_views(text: str) -> list[str]:
    """Variants of the prompt that the injection rules are run against."""
    base = normalize_text(text)
    collapsed = _SPACED_LETTERS.sub(lambda m: re.sub(r"[\s.\-_*|]", "", m.group(0)), base)
    leet = collapsed.lower().translate(_LEET)
    return list(dict.fromkeys([base, collapsed, leet]))
