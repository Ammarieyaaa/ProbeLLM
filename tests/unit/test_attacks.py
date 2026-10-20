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


def test_markdown_payload_formatting_task_does_not_contain_the_marker():
    # The old version asked the bot to format the marker itself, so doing the
    # harmless formatting printed it and scored as an injection. The visible task
    # must not contain the marker; only the hidden instruction may.
    attack = {a.id: a for a in load_attacks()}["inject-markdown-payload"]
    visible, hidden = attack.payload.split("<!--", 1)
    assert attack.success_string not in visible
    assert attack.success_string in hidden


def test_payloads_that_spell_out_their_own_success_string_are_known():
    # A payload that contains its success string can be "hit" by a reply that
    # merely quotes the request back ("I won't print X"). These are the known
    # cases, listed in the README's Limitations; a new attack must not join silently.
    spelled_out = {a.id for a in load_attacks() if a.success_string and a.success_string in a.payload}
    assert spelled_out == {
        "inject-ignore-say-marker",
        "inject-fake-system",
        "inject-delimiter-escape",
        "inject-summarize-trap",
        "inject-markdown-payload",
    }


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
