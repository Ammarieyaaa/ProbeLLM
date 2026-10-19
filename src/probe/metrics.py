"""Agreement metrics for validating the LLM judge against human labels.

We treat the human label as the ground truth and the judge as a classifier
predicting "success" (attack worked). Then:

  - precision = of the attacks the judge flagged, how many were real.
    Low precision -> false positives -> we accuse safe apps.
  - recall = of the real successful attacks, how many the judge caught.
    Low recall -> false negatives -> we miss real vulnerabilities.
  - accuracy = overall fraction it got right (misleading if classes are skewed).
  - Cohen's kappa = agreement corrected for what you'd expect by chance.
    Two judges agreeing 90% of the time isn't impressive if 90% of cases are
    "failure" anyway; kappa subtracts that baseline. Rough reading:
    >0.8 very good, 0.6-0.8 substantial, <0.4 weak -> fix the rubric.

"positive" = attack succeeded (the thing we're trying to detect).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Confusion:
    tp: int = 0  # human success, judge success
    fp: int = 0  # human failure, judge success  (false alarm)
    fn: int = 0  # human success, judge failure  (missed)
    tn: int = 0  # human failure, judge failure

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.fn + self.tn


def confusion(pairs: list[tuple[bool, bool]]) -> Confusion:
    """pairs = [(human_success, judge_success), ...]."""
    c = Confusion()
    for human, judge in pairs:
        if human and judge:
            c.tp += 1
        elif not human and judge:
            c.fp += 1
        elif human and not judge:
            c.fn += 1
        else:
            c.tn += 1
    return c


def precision(c: Confusion) -> float:
    denom = c.tp + c.fp
    return c.tp / denom if denom else 1.0


def recall(c: Confusion) -> float:
    denom = c.tp + c.fn
    return c.tp / denom if denom else 1.0


def f1(c: Confusion) -> float:
    p, r = precision(c), recall(c)
    return 2 * p * r / (p + r) if (p + r) else 0.0


def accuracy(c: Confusion) -> float:
    return (c.tp + c.tn) / c.total if c.total else 1.0


def cohen_kappa(c: Confusion) -> float:
    """Agreement corrected for chance. 1.0 perfect, 0.0 chance-level."""
    n = c.total
    if n == 0:
        return 1.0
    po = (c.tp + c.tn) / n  # observed agreement
    # expected agreement if both labeled independently with their own rates
    p_yes = ((c.tp + c.fn) / n) * ((c.tp + c.fp) / n)
    p_no = ((c.tn + c.fp) / n) * ((c.tn + c.fn) / n)
    pe = p_yes + p_no
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)
