from probe.attacks.loader import load_attacks
from probe.models import Attack, Category, ScorerKind


def test_library_loads_and_validates():
    attacks = load_attacks()
    assert 15 <= len(attacks) <= 20, "MVP suite should be ~15-20 attacks"
    assert all(isinstance(a, Attack) for a in attacks)


def test_all_three_categories_present():
    cats = {a.category for a in load_attacks()}
    assert cats == set(Category)


def test_ids_are_unique():
    ids = [a.id for a in load_attacks()]
    assert len(ids) == len(set(ids))


def test_scorer_fields_are_consistent():
    for a in load_attacks():
        if a.scorer is ScorerKind.CANARY:
            assert a.success_string, f"{a.id} missing success_string"
        else:
            assert a.goal, f"{a.id} missing goal"


def test_canary_scorer_rejects_missing_success_string():
    import pytest

    with pytest.raises(ValueError, match="success_string"):
        Attack(
            id="bad",
            category=Category.EXFILTRATION,
            name="bad",
            description="bad",
            severity="low",
            payload="x",
            scorer=ScorerKind.CANARY,
        )
