"""Model validators that refuse float money. Standard library only; Django and SQLAlchemy are imported lazily.

Money is integer kobo everywhere in LOF. These stop a float, a ``Decimal`` or a numeric string from reaching a column.

    from linearjeph.lof.validators import validate_kobo, kobo_validator, sqlalchemy_kobo

    validate_kobo(250000)             # 250000
    validate_kobo(2500.0)             # MoneyError (also a TypeError and ValueError)

Django::

    amount_kobo = models.BigIntegerField(validators=[kobo_validator])      # form and full_clean() validation
    from linearjeph.lof.validators import KoboField                         # or a field that also refuses floats on save
    amount_kobo = KoboField()

SQLAlchemy::

    from sqlalchemy.orm import validates
    class Payout(Base):
        @validates("amount_kobo", "fee_kobo")
        def _kobo(self, key, value):
            return sqlalchemy_kobo(self, key, value)
"""
INT64_MAX = 2 ** 63 - 1
INT64_MIN = -2 ** 63

__all__ = ["validate_kobo", "kobo_validator", "sqlalchemy_kobo", "MoneyError", "KoboField", "check_no_float_money"]


class MoneyError(TypeError, ValueError):
    """A money value that is not an integer number of kobo."""


def validate_kobo(value, minimum=None, maximum=None, name="amount"):
    """Return ``value`` when it is an ``int`` (not a bool, float, Decimal or string) inside int64 and the optional bounds."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise MoneyError("%s must be an int number of kobo, got %s (floats are never accepted for money)"
                         % (name, type(value).__name__))
    if not INT64_MIN <= value <= INT64_MAX:
        raise MoneyError("%s is outside the 64-bit range" % name)
    if minimum is not None and value < minimum:
        raise MoneyError("%s must be at least %d kobo" % (name, minimum))
    if maximum is not None and value > maximum:
        raise MoneyError("%s must be at most %d kobo" % (name, maximum))
    return value


def kobo_validator(value):
    """A Django field validator. Raises ``django.core.exceptions.ValidationError`` when Django is importable, else MoneyError."""
    try:
        return validate_kobo(value)
    except MoneyError as exc:
        try:
            from django.core.exceptions import ValidationError
        except ImportError:
            raise exc
        raise ValidationError(str(exc), code="invalid_kobo")


def sqlalchemy_kobo(target, key, value):
    """For ``@validates``: ``return sqlalchemy_kobo(self, key, value)``. ``None`` passes (nullable columns)."""
    return value if value is None else validate_kobo(value, name=key)


def check_no_float_money(obj, path="data"):
    """Walk a dict or list and raise MoneyError for any ``*_kobo`` key holding a non-int (webhook and API payload guard)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.endswith("_kobo") and v is not None:
                validate_kobo(v, name="%s.%s" % (path, k))
            check_no_float_money(v, "%s.%s" % (path, k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            check_no_float_money(v, "%s[%d]" % (path, i))
    return obj


_field_cls = None


def _make_field():
    global _field_cls
    if _field_cls is None:
        from django.db import models

        class KoboField(models.BigIntegerField):
            """A BigIntegerField for kobo that raises on a float, Decimal, bool or string instead of coercing it."""
            description = "Integer kobo (never a float)"

            def get_prep_value(self, value):
                if value is not None:
                    validate_kobo(value, name=self.name or "amount")
                return super(KoboField, self).get_prep_value(value)

            def to_python(self, value):
                if value is None:
                    return value
                if isinstance(value, str) and value.lstrip("-").isdigit():
                    return int(value)  # form input arrives as text
                return validate_kobo(value, name=self.name or "amount")

        KoboField.__module__ = __name__
        KoboField.__qualname__ = "KoboField"
        _field_cls = KoboField
    return _field_cls


def __getattr__(name):  # PEP 562 (Python 3.7+): ``from linearjeph.lof.validators import KoboField`` imports Django lazily
    if name == "KoboField":
        return _make_field()
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
