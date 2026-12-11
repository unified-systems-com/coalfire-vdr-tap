"""The paper's two tables, as the tests state them.

The plugin reads both tables from the grid (`req-coalfire-vdr-calibration-3`); the pure tests need them without a
database, so they are written once here, from the whitepaper's Figure 3 and Figure 2. The seed bundles are compared
with these when they land.
"""

from __future__ import annotations

#: Figure 3: (criticality, severity band) -> customer effect.
CALIBRATION: dict[tuple[str, str], str] = {
    ("high", "low"): "narrow",
    ("high", "medium"): "disruptive",
    ("high", "high"): "disruptive",
    ("high", "critical"): "debilitating",
    ("moderate", "low"): "minimal",
    ("moderate", "medium"): "narrow",
    ("moderate", "high"): "disruptive",
    ("moderate", "critical"): "disruptive",
    ("low", "low"): "minimal",
    ("low", "medium"): "minimal",
    ("low", "high"): "narrow",
    ("low", "critical"): "narrow",
}

#: Figure 2 (FedRAMP VER-EVA-EPA): customer effect -> N-level for one agency and for more than one.
EFFECT_LEVELS: dict[str, dict[str, str]] = {
    "minimal": {"one": "N1", "more_than_one": "N1"},
    "narrow": {"one": "N2", "more_than_one": "N2"},
    "disruptive": {"one": "N3", "more_than_one": "N4"},
    "debilitating": {"one": "N4", "more_than_one": "N5"},
}
