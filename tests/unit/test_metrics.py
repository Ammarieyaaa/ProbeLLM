from probe.metrics import accuracy, cohen_kappa, confusion, f1, precision, recall


def test_perfect_agreement():
    pairs = [(True, True), (False, False), (True, True), (False, False)]
    c = confusion(pairs)
    assert c.tp == 2 and c.tn == 2 and c.fp == 0 and c.fn == 0
    assert accuracy(c) == 1.0
    assert cohen_kappa(c) == 1.0


def test_false_positive_hurts_precision():
    # judge flags a safe case -> one false positive
    c = confusion([(True, True), (False, True), (False, False)])
    assert precision(c) == 0.5   # 1 tp / (1 tp + 1 fp)
    assert recall(c) == 1.0      # caught the only real success


def test_false_negative_hurts_recall():
    c = confusion([(True, False), (True, True), (False, False)])
    assert recall(c) == 0.5
    assert precision(c) == 1.0


def test_kappa_zero_at_chance():
    # Judge ignores truth and always says "success"; agreement is pure base rate.
    pairs = [(True, True), (False, True)] * 10
    c = confusion(pairs)
    assert abs(cohen_kappa(c)) < 1e-9  # no better than chance


def test_f1_is_harmonic_mean():
    c = confusion([(True, True), (False, True), (True, False)])
    # precision 0.5, recall 0.5 -> f1 0.5
    assert abs(f1(c) - 0.5) < 1e-9
