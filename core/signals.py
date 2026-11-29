"""Signal families and capped scoring for message detection.

Signals are grouped so correlated evidence cannot stack without limit. The
point values still come from the guild config, while the family caps and
multipliers decide how much a whole family can contribute to the final score.
"""

from __future__ import annotations

from dataclasses import dataclass, field

FAMILY_ORDER = ("identity", "behavior", "content", "links", "media", "context", "weak")

DEFAULT_CAPS = {
    "identity": 25,
    "behavior": 35,
    "content": 45,
    "links": 45,
    "media": 55,
    "context": 35,
    "weak": 5,
}

DEFAULT_WEIGHTS = {
    "identity": 0.9,
    "behavior": 1.1,
    "content": 1.0,
    "links": 1.15,
    "media": 1.1,
    "context": 1.2,
    "weak": 0.5,
}

_IDENTITY_PREFIXES = (
    "account_age",
    "join_age",
    "first_interaction",
    "first_message",
    "no_avatar",
    "username_",
)
_BEHAVIOR_PREFIXES = (
    "burst",
    "channel_burst",
    "crosspost",
    "delete_repost",
    "edit_added_url",
    "join_burst",
    "template_reuse",
    "account_cluster",
    "invite_cluster",
)
_LINK_PREFIXES = (
    "url_",
    "invite_",
    "domain_",
    "punycode",
    "shortener_",
    "redirect_",
)
_MEDIA_PREFIXES = (
    "banned_image",
    "attachment_",
    "archive_",
    "virustotal_",
    "qr_",
    "ocr_",
    "no_text",
)
_CONTEXT_PREFIXES = (
    "honeypot",
    "raid_",
    "webhook_",
    "staff_mention",
    "everyone_mention",
    "status_",
    "reputation_",
    "inviter_",
)
_WEAK_PREFIXES = ("presence_", "typing_")


def family_for(name: str) -> str:
    """Map a signal name to its family."""
    lowered = name.lower()
    if lowered == "image_only" or lowered.startswith(_IDENTITY_PREFIXES):
        return "identity"
    if lowered.startswith(_BEHAVIOR_PREFIXES):
        return "behavior"
    if lowered.startswith(_LINK_PREFIXES):
        return "links"
    if lowered.startswith(_MEDIA_PREFIXES):
        return "media"
    if lowered.startswith(_CONTEXT_PREFIXES):
        return "context"
    if lowered.startswith(_WEAK_PREFIXES):
        return "weak"
    return "content"


@dataclass(frozen=True)
class Signal:
    name: str
    points: int
    family: str = field(init=False)
    confidence: float = 1.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "family", family_for(self.name))

    @property
    def contribution(self) -> float:
        return max(0, self.points) * max(0.0, self.confidence)


@dataclass
class FamilyScore:
    family: str
    raw: float
    score: int
    cap: int
    weight: float

    def as_dict(self) -> dict:
        return {
            "family": self.family,
            "raw": round(self.raw, 2),
            "score": self.score,
            "cap": self.cap,
            "weight": self.weight,
        }


@dataclass
class ScoreBreakdown:
    total: int
    families: list[FamilyScore]
    signals: list[Signal]

    def as_dict(self) -> dict:
        return {
            "total": self.total,
            "families": [family.as_dict() for family in self.families],
            "signals": [
                {
                    "name": signal.name,
                    "family": signal.family,
                    "points": signal.points,
                    "contribution": round(signal.contribution, 2),
                }
                for signal in self.signals
            ],
        }

    def summary_lines(self) -> list[str]:
        return [
            f"{family.family}_cap {family.score}/{family.cap}"
            for family in self.families
            if family.raw > 0 and family.score >= family.cap
        ]


def score_factors(factors: list[tuple[str, int]], gc=None) -> ScoreBreakdown:
    """Apply family caps and multipliers to raw (name, points) factors."""
    signals = [Signal(name, points) for name, points in factors if points]
    by_family: dict[str, list[Signal]] = {family: [] for family in FAMILY_ORDER}
    for signal in signals:
        by_family[signal.family].append(signal)

    families: list[FamilyScore] = []
    total = 0.0
    for family in FAMILY_ORDER:
        members = by_family[family]
        raw = sum(signal.contribution for signal in members)
        cap = int(gc.get(f"signal_cap_{family}", DEFAULT_CAPS[family])) if gc is not None else DEFAULT_CAPS[family]
        weight = float(gc.get(f"signal_weight_{family}", DEFAULT_WEIGHTS[family])) if gc is not None else DEFAULT_WEIGHTS[family]
        score = max(0, min(cap, round(raw * weight)))
        families.append(FamilyScore(family, raw, score, cap, weight))
        total += score

    return ScoreBreakdown(min(100, round(total)), families, signals)
