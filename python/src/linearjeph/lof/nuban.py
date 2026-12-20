"""Nigerian NUBAN check digit (contract section 6). Standard library only."""
import re

__all__ = ["check_digit", "valid", "WEIGHTS"]

WEIGHTS = (3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3)


def _bank(bank_code):
    if not isinstance(bank_code, str) or not re.fullmatch(r"\d{3}|\d{6}", bank_code):
        raise ValueError("bank_code must be 3 or 6 digits")
    return bank_code.rjust(6, "0")


def check_digit(bank_code, serial9):
    """Check digit (0..9) for a 9 digit serial under a bank code (3 digit codes are left padded to 6 with zeros)."""
    if not isinstance(serial9, str) or not re.fullmatch(r"\d{9}", serial9):
        raise ValueError("serial must be exactly 9 digits")
    digits = _bank(bank_code) + serial9
    total = sum(int(d) * w for d, w in zip(digits, WEIGHTS))
    return (10 - total % 10) % 10


def valid(bank_code, account):
    """True when ``account`` (10 digits) passes the check digit for ``bank_code``. Bad input returns False."""
    try:
        if not isinstance(account, str) or not re.fullmatch(r"\d{10}", account):
            return False
        return check_digit(bank_code, account[:9]) == int(account[9])
    except ValueError:
        return False
