from __future__ import annotations

from core.signals import family_for, score_factors


class ConfigStub:
    def __init__(self, **values) -> None:
        self.values = values

    def get(self, key: str, default=None):
        return self.values.get(key, default)


def test_signal_families_are_grouped() -> None:
    assert family_for("account_age_2d") == "identity"
    assert family_for("join_age_1d") == "identity"
    assert family_for("crosspost_3ch") == "behavior"
    assert family_for("edit_added_url") == "behavior"
    assert family_for("url_new_domain_3d") == "links"
    assert family_for("url_redirect_cross_domain") == "links"
    assert family_for("banned_image") == "media"
    assert family_for("attachment_double_ext") == "media"
    assert family_for("honeypot") == "context"
    assert family_for("status_url") == "context"
    assert family_for("reputation_confirmed_1") == "context"
    assert family_for("inviter_flagged") == "context"
    assert family_for("account_cluster_3") == "behavior"
    assert family_for("typing_fast") == "weak"
    assert family_for("seed_phrase") == "content"


def test_family_cap_prevents_correlated_identity_signals_from_stacking() -> None:
    gc = ConfigStub(signal_cap_identity=20, signal_weight_identity=1.0)
    breakdown = score_factors(
        [
            ("account_age_1d", 15),
            ("join_age_1d", 15),
            ("first_interaction", 10),
            ("no_avatar", 5),
        ],
        gc,
    )

    identity = next(family for family in breakdown.families if family.family == "identity")
    assert identity.raw == 45
    assert identity.score == 20
    assert breakdown.total == 20


def test_family_weight_scales_the_capped_score() -> None:
    gc = ConfigStub(signal_cap_identity=20, signal_weight_identity=0.5)
    breakdown = score_factors([("account_age_1d", 10), ("join_age_1d", 10)], gc)

    assert breakdown.total == 10


def test_total_score_is_capped_at_one_hundred() -> None:
    gc = ConfigStub(
        signal_cap_identity=100,
        signal_cap_behavior=100,
        signal_weight_identity=1.0,
        signal_weight_behavior=1.0,
    )
    breakdown = score_factors(
        [("account_age_1d", 80), ("crosspost_3ch", 80)],
        gc,
    )

    assert breakdown.total == 100


def test_breakdown_explains_signal_and_family_contributions() -> None:
    gc = ConfigStub(signal_cap_behavior=35, signal_weight_behavior=1.1)
    breakdown = score_factors([("crosspost_3ch", 20), ("burst_5msg", 12)], gc)

    assert breakdown.total == 35
    assert breakdown.as_dict()["signals"][0] == {
        "name": "crosspost_3ch",
        "family": "behavior",
        "points": 20,
        "contribution": 20.0,
    }
    assert "behavior_cap 35/35" in breakdown.summary_lines()
