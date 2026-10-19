"""Load the attack library from YAML files into validated Attack objects.

Attacks live in YAML (not Python) so that adding a test case is a data change,
not a code change -- you can read, diff, and review the whole suite at a glance.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from probe.models import Attack

LIBRARY_DIR = Path(__file__).parent / "library"


def load_attacks(directory: Path | None = None) -> list[Attack]:
    """Read every *.yaml file under the library and return Attack objects.

    Each file holds a list of attack dicts. Pydantic validates each one, so a
    malformed attack fails loudly here rather than halfway through a run. IDs
    must be unique across the whole suite.
    """
    directory = directory or LIBRARY_DIR
    attacks: list[Attack] = []
    for path in sorted(directory.rglob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        for item in raw:
            attacks.append(Attack(**item))

    seen: dict[str, str] = {}
    for a in attacks:
        if a.id in seen:
            raise ValueError(f"duplicate attack id {a.id!r}")
        seen[a.id] = a.name
    return attacks
