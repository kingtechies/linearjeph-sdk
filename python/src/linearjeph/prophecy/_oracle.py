"""Types, date conversion and the grouped helpers of the Prophecy Oracle tools (used by linearjeph.prophecy)."""
import json
import math
from datetime import date, datetime
from keyword import iskeyword
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, Optional, TypedDict



class OracleWord(TypedDict):
    term: str
    meaning: str


class OraclePlain(TypedDict, total=False):
    """The result in everyday words. trust says how far to rely on it."""

    what: str
    means: str
    next: str
    trust: str
    words: List[OracleWord]


class OracleResult(TypedDict, total=False):
    """One tool result. Within version 1.x fields are only added, never renamed or removed: ignore ones you do not know.
    basis is "evidence", "framework" or "tradition"; a tradition result is not evidence and never changes the forecast."""

    tool: str
    title: str
    basis: str
    note: str
    version: str
    summary: str
    sections: List[Dict[str, Any]]
    actions: List[Dict[str, str]]
    sources: List[Dict[str, str]]
    confidence: str
    limits: List[str]
    data: Dict[str, Any]
    plain: OraclePlain
    saved: Optional[Dict[str, str]]
    save_note: str


class OracleCatalogue(TypedDict, total=False):
    version: str
    groups: List[Dict[str, str]]
    tools: List[Dict[str, Any]]


class Decision(TypedDict, total=False):
    """One entry of the decision log. status: open, due, reviewed or dropped. outcome is {} until reviewed."""

    id: int
    title: str
    metric: str
    metric_label: str
    unit: str
    baseline: Optional[float]
    low: Optional[float]
    likely: Optional[float]
    high: Optional[float]
    probability: Optional[float]
    kill_value: Optional[float]
    review_on: str
    status: str
    actual: Optional[float]
    outcome: Dict[str, Any]
    note: str
    created_at: str


OracleInput = Mapping[str, Any]
Run = Callable[..., OracleResult]


def prepare(value: Any, error: Callable[[str], Exception], name: str = "input", depth: int = 0) -> Any:
    """Turn date and aware datetime objects into the text the tools accept; refuse what cannot be sent faithfully.
    Messages name the field, never the value."""
    if isinstance(value, datetime):  # before date: a datetime is also a date
        if value.tzinfo is None or value.utcoffset() is None:
            raise error("Prophecy oracle input '%s' is a datetime without a time zone; use an aware one, "
                        "for example datetime(2027, 1, 31, 14, 30, tzinfo=timezone.utc)" % name)
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise error("Prophecy oracle input '%s' is not a finite number" % name)
        return value
    if depth > 8:
        raise error("Prophecy oracle input is nested too deeply")
    if isinstance(value, Mapping):
        return {k: prepare(v, error, str(k), depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [prepare(v, error, name, depth + 1) for v in value]
    try:
        json.dumps(value)
    except (TypeError, ValueError):
        raise error("Prophecy oracle input '%s' cannot be sent as JSON (%s)" % (name, type(value).__name__)) from None
    return value


# One line per group: adding a tool is one word here. oracle() already reaches any key without it.
TOOL_GROUPS = {
    "start": "ask topics explain_report glossary vision brief connect seer",
    "quantum": "futures choose search cycles circuit links similar_days mind learn entangle",
    "physics": "momentum waves cooling aftershocks tipping futures spread gravity flow equilibrium entropy magnet",
    "patterns": "find relations sequences baskets anomaly sky_test my_report",
    "learn": "segments predict drivers next_best payments_watch",
    "craft": "geomancy ifa dream wheel elements spellbook colours_herbs_stones traditions practice compare love space",
    "faith": "scripture discern calendar stewardship prayer_and_reflection ethics_check",
    "sky": "business_chart forecast timing partners vedic chinese tonight events "
           "patterns lots returns progressions profections fixed_stars horary electional relationship vedic_deep bazi nine_star_ki relocation",
    "almanac": "today planetary_hours moon_plan ritual",
    "cards": "tarot iching runes numerology name_compare intuition",
    "mind": "message customer pricing churn journey founder_bias negotiation interests",
    "seo": "page keywords topical_map ai_answers brief decay opportunity schema",
    "decide": "choice simulate premortem price_change runway experiment priorities council forecast commit review",
    "machines": "fleet failure maintenance sensor oee yield robotics unit_cost supply warranty rollout",
    "industry": "playbook life_stage risks metrics unit_economics",
}


class ToolGroup:
    """The helpers of one group: group.name(input=None, save=False, idempotency_key=None) runs the tool "<group>.<name>"."""

    def __init__(self, group: str, run: Run) -> None:
        for name in TOOL_GROUPS[group].split():
            attr = name + "_" if iskeyword(name) else name  # machines.yield_ runs "machines.yield"
            setattr(self, attr, self._helper(run, group + "." + name, attr))

    @staticmethod
    def _helper(run: Run, key: str, name: str) -> Callable[..., OracleResult]:
        def call(input: Optional[OracleInput] = None, *, save: bool = False, idempotency_key: Optional[str] = None) -> OracleResult:
            return run(key, input, save=save, idempotency_key=idempotency_key)

        call.__name__ = name
        call.__doc__ = 'Run the Oracle tool "%s".' % key
        return call

    if TYPE_CHECKING:  # the helpers are set above; this tells type checkers what they look like
        def __getattr__(self, name: str) -> Callable[..., OracleResult]: ...
