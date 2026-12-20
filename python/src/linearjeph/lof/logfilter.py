"""Structured-log PII redaction for the standard ``logging`` module. Standard library only.

    import logging
    from linearjeph.lof import logfilter
    logfilter.install()                              # on every handler of the root logger
    logging.getLogger("pay").info("user %s paid, email a@b.com card 4111 1111 1111 1111", uid)
    # -> user 42 paid, email [email] card [card]

Redacts: email addresses, card numbers (13-19 digits that pass Luhn, with spaces or dashes), Nigerian phone numbers, 11 digit
runs (BVN and NIN shaped), account numbers after an ``account`` label, JWTs, ``Bearer`` tokens, LINEARJEPH and LOF secrets
(``ljk_``, ``lofbk_``, ``whsec_``, ``lofc_``) and the value after ``password=``, ``pin:``, ``secret=``, ``token=`` style labels.
It never raises: a failure leaves the record as it was (and drops nothing).
"""
import logging
import re

__all__ = ["redact", "PiiFilter", "install"]

_STD = frozenset(logging.LogRecord("x", 0, "x", 0, "x", (), None).__dict__) | {"message", "asctime", "taskName"}


def _luhn(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _card(m):
    digits = re.sub(r"\D", "", m.group(0))
    return "[card]" if 13 <= len(digits) <= 19 and _luhn(digits) else m.group(0)


_PATTERNS = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "[jwt]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [token]"),
    (re.compile(r"\b(?:ljk|lofbk|whsec|lofc|lofr1|lofs1|lofcsrf1)_[A-Za-z0-9_.-]{8,}"), "[secret]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|pin|secret|token|api[_-]?key|authorization)(\s*[=:]\s*[\"']?)(?!\[)[^\s,;&\"']+"),
     r"\1\2[redacted]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[email]"),
    (re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d])"), _card),
    (re.compile(r"(?<!\d)(?:\+?234|0)[789][01]\d{8}(?!\d)"), "[phone]"),
    (re.compile(r"(?i)(\baccount(?:[_ ]?(?:no|number|num))?\W{0,3})\d{10}(?!\d)"), r"\1[account]"),
    (re.compile(r"(?<![\d.])\d{11}(?![\d])"), "[id]"),
]


def redact(text):
    """Return ``text`` with PII and secrets replaced by labels."""
    if not isinstance(text, str) or not text:
        return text
    for rx, repl in _PATTERNS:
        text = rx.sub(repl, text)
    return text


class PiiFilter(logging.Filter):
    """A ``logging.Filter`` that redacts the message, string arguments ``extra`` fields and the traceback text."""

    def filter(self, record):
        try:
            record.msg = redact(record.getMessage())
            record.args = ()
            if record.exc_info and not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            if record.exc_text:
                record.exc_text = redact(record.exc_text)
            for k, v in list(record.__dict__.items()):
                if k not in _STD and isinstance(v, str):
                    record.__dict__[k] = redact(v)
        except Exception:  # never lose or break a log line because redaction failed
            pass
        return True


def install(handlers=None):
    """Attach one ``PiiFilter`` to each handler (default: the root logger's handlers). Returns the filter."""
    f = PiiFilter()
    for h in handlers if handlers is not None else logging.getLogger().handlers:
        h.addFilter(f)
    return f
