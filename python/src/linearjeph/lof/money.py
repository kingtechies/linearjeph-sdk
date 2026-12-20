"""LOF money: integer kobo only, never a float (contract section 6). Standard library only."""
import re

__all__ = ["parse", "format", "allocate", "fee_bps", "add", "sub", "INT64_MIN", "INT64_MAX"]

INT64_MIN = -(2 ** 63)
INT64_MAX = 2 ** 63 - 1
_PARSE = re.compile(r"(-?)(0|[1-9][0-9]{0,15})(?:\.([0-9]{1,2}))?")


def _int(name, v):
    if isinstance(v, bool) or not isinstance(v, int):
        raise TypeError("%s must be an int number of kobo, got %s (floats are never accepted for money)"
                        % (name, type(v).__name__))
    return v


def _fit(v):
    if v < INT64_MIN or v > INT64_MAX:
        raise OverflowError("amount overflows a signed 64 bit integer of kobo")
    return v


def parse(text):
    """``"12.30"`` -> ``1230``. Only a string is accepted (a float raises TypeError). Grammar:
    ``-?(0|[1-9]\\d{0,15})(\\.\\d{1,2})?``; scientific notation, commas, spaces and a bare trailing dot raise ValueError."""
    if not isinstance(text, str):
        raise TypeError("money.parse takes a string such as '12.30', got %s (floats are never accepted for money)"
                        % type(text).__name__)
    m = _PARSE.fullmatch(text)
    if not m:
        raise ValueError("not a valid money amount (use digits with at most 2 decimals, e.g. '12.30')")
    kobo = int(m.group(2)) * 100 + int((m.group(3) or "0").ljust(2, "0"))
    return _fit(-kobo if m.group(1) else kobo)


def format(kobo):  # noqa: A001 - the contract name
    """``1230`` -> ``"12.30"`` and ``-799`` -> ``"-7.99"``."""
    k = _int("kobo", kobo)
    sign = "-" if k < 0 else ""
    q, r = divmod(abs(k), 100)
    return "%s%d.%02d" % (sign, q, r)


def allocate(total, ratios):
    """Split ``total`` kobo by integer ``ratios`` with the largest remainder method; ties go to the lower index.
    The parts always add up to ``total`` exactly."""
    t = _int("total", total)
    if t < 0:
        raise ValueError("total must not be negative")
    rs = [_int("ratio", r) for r in ratios]
    if not rs or any(r < 0 for r in rs) or sum(rs) <= 0:
        raise ValueError("ratios must be non-negative integers with a positive sum")
    s = sum(rs)
    parts = [t * r // s for r in rs]
    left = t - sum(parts)
    order = sorted(range(len(rs)), key=lambda i: (-((t * rs[i]) % s), i))
    for i in order[:left]:
        parts[i] += 1
    return parts


def fee_bps(amount, bps):
    """Fee in kobo for ``bps`` basis points, rounded half up: ``(amount * bps + 5000) // 10000``."""
    a, b = _int("amount", amount), _int("bps", bps)
    if a < 0 or b < 0:
        raise ValueError("amount and bps must not be negative")
    return _fit((a * b + 5000) // 10000)


def add(a, b):
    """Checked addition: raises OverflowError outside the signed 64 bit range, TypeError for a non-int."""
    return _fit(_int("a", a) + _int("b", b))


def sub(a, b):
    """Checked subtraction: raises OverflowError outside the signed 64 bit range, TypeError for a non-int."""
    return _fit(_int("a", a) - _int("b", b))
