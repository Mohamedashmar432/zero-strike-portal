"""Optional pattern-based PII redaction for stored scan evidence (workspace flag
`redact_pii_in_stored_snippets`, default off).

High-precision patterns only: email addresses, US SSNs, Luhn-valid payment-card numbers, and phone
numbers in clearly formatted `+<country> ...` or `(xxx) xxx-xxxx` forms. Deliberately NOT attempted:
IPv4 (not PII here), ICD-10 or other medical codes, names, addresses. This is pattern matching, not
a guarantee -- unformatted or unusual PII will pass through. Independent of `secret_redaction`.

`redact_pii` is idempotent: the replacement tokens contain nothing any pattern matches.
"""

import json
import re
from typing import Any

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_SSN = re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])")
# 13-19 digits, optionally grouped by single spaces or dashes; first digit 3-6 (card networks).
_CARD = re.compile(r"(?<![\d-])[3-6](?:[ -]?\d){12,18}(?![\d-])")
_PHONE_INTL = re.compile(r"(?<![\w+])\+[1-9]\d{0,2}[ .-]\(?\d{1,4}\)?(?:[ .-]\d{2,4}){1,3}(?!\d)")
_PHONE_US = re.compile(r"(?<!\d)\(\d{3}\) \d{3}-\d{4}(?!\d)")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _card_sub(m: re.Match) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    return "[REDACTED:CARD]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)


def _intl_phone_sub(m: re.Match) -> str:
    return "[REDACTED:PHONE]" if 8 <= len(re.sub(r"\D", "", m.group(0))) <= 15 else m.group(0)


def redact_pii(text: str) -> str:
    if not text:
        return text
    text = _EMAIL.sub("[REDACTED:EMAIL]", text)
    text = _SSN.sub("[REDACTED:SSN]", text)
    text = _CARD.sub(_card_sub, text)
    text = _PHONE_INTL.sub(_intl_phone_sub, text)
    return _PHONE_US.sub("[REDACTED:PHONE]", text)


def _walk(value: Any) -> Any:
    if isinstance(value, str):
        return redact_pii(value)
    if isinstance(value, list):
        return [_walk(v) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v) for k, v in value.items()}
    return value


def redact_pii_json(raw_json: str) -> str | None:
    """Redact every string VALUE of a JSON document and re-serialise, so structure cannot break.

    Returns None when the text is not parseable JSON: the caller must then not store it, since a
    document we cannot walk is a document we cannot promise to have redacted.
    """
    try:
        doc = json.loads(raw_json)
    except ValueError:
        return None
    return json.dumps(_walk(doc), indent=2, ensure_ascii=False)
