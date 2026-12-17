"""The CVSS 3.0 and 3.1 Environmental score and its severity band (`req-coalfire-vdr-score`).

Pure Python: nothing here imports Django or the grid, so the arithmetic is tested without a database and can move to
`compliance_core`, which owns the vulnerability record and holds no CVSS arithmetic today.

The equations are FIRST's, section 7.3 of the specification for each version ("CVSS v3.1 Specification Document" and
"CVSS v3.0 Specification Document"). The two versions differ in two places, both kept here on purpose:

* **Roundup.** v3.0 defines it as the smallest number, to one decimal place, equal to or higher than its input. v3.1
  redefines it on integers so that floating-point noise cannot push a score up a tenth (its Appendix A).
* **Modified impact, changed scope.** v3.0: ``7.52 x (MISS - 0.029) - 3.25 x (MISS - 0.02)^15``.
  v3.1: ``7.52 x (MISS - 0.029) - 3.25 x (MISS x 0.9731 - 0.02)^13``.

The Coalfire method reads the Environmental score and never the Base score; the Base score is returned beside it so
a row can show both. Temporal metrics are not read: a vulnerability record carries none, and Not Defined is 1.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

SUPPORTED_VERSIONS = ("3.0", "3.1")

#: The severity bands the paper reads (its Figure 3), by their lower bound. An Environmental score of 0.0 is below
#: the paper's lowest band and is returned as `low`: a local choice (`req-coalfire-vdr-score-4`).
BANDS = (("critical", 9.0), ("high", 7.0), ("medium", 4.0), ("low", 0.0))

_BASE_KEYS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_BASE_VALUES = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("H", "L", "N"),
    "I": ("H", "L", "N"),
    "A": ("H", "L", "N"),
}
#: Environmental metrics a stamp's fragment may set, with the values the specification allows. `X` (Not Defined) is
#: accepted for every one, as the specification writes it.
ENVIRONMENTAL_VALUES = {
    "CR": ("X", "H", "M", "L"),
    "IR": ("X", "H", "M", "L"),
    "AR": ("X", "H", "M", "L"),
    "MAV": ("X", "N", "A", "L", "P"),
    "MAC": ("X", "L", "H"),
    "MPR": ("X", "N", "L", "H"),
    "MUI": ("X", "N", "R"),
    "MS": ("X", "U", "C"),
    "MC": ("X", "H", "L", "N"),
    "MI": ("X", "H", "L", "N"),
    "MA": ("X", "H", "L", "N"),
}
#: Temporal metrics may appear in a finding's vector; they are validated and not used.
_TEMPORAL_VALUES = {
    "E": ("X", "H", "F", "P", "U"),
    "RL": ("X", "U", "W", "T", "O"),
    "RC": ("X", "C", "R", "U"),
}

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQUIREMENT = {"X": 1.0, "H": 1.5, "M": 1.0, "L": 0.5}


class Unscorable(ValueError):
    """The vector cannot be scored: it is absent, of an unsupported version, or malformed. `reason` says which."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason


class FragmentError(ValueError):
    """An Environmental fragment is not one this module accepts (`req-coalfire-vdr-environmental-metrics-1`)."""


@dataclass(frozen=True)
class Score:
    """One scored vector: both scores, the full Environmental vector that was scored, and the band."""

    version: str
    base_score: float
    environmental_score: float
    environmental_vector: str
    band: str


def roundup(value: float, version: str) -> float:
    """The specification's Roundup for ``version``."""
    if version == "3.0":
        return math.ceil(value * 10) / 10
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def band_of(score: float) -> str:
    """The severity band of a score, by the paper's bounds."""
    for name, lower in BANDS:
        if score >= lower:
            return name
    return "low"


def parse_fragment(fragment: str) -> dict[str, str]:
    """A stamp's Environmental fragment as a mapping, or `FragmentError` saying what is wrong with it.

    A fragment is one or more ``KEY:VALUE`` pairs joined by ``/``: Environmental keys only, each once, each with a
    value the specification allows. A fragment that sets nothing (empty, or every value ``X``) is refused, because
    with nothing set the Environmental score equals the Base score.
    """
    if not isinstance(fragment, str) or not fragment.strip():
        raise FragmentError("the fragment sets no metric")
    metrics: dict[str, str] = {}
    for part in fragment.strip().split("/"):
        key, sep, value = part.partition(":")
        if not sep or not key or not value:
            raise FragmentError(f"{part!r} is not KEY:VALUE")
        if key not in ENVIRONMENTAL_VALUES:
            raise FragmentError(f"{key!r} is not an Environmental metric")
        if key in metrics:
            raise FragmentError(f"{key!r} is set twice")
        if value not in ENVIRONMENTAL_VALUES[key]:
            raise FragmentError(f"{value!r} is not a value of {key}")
        metrics[key] = value
    if all(value == "X" for value in metrics.values()):
        raise FragmentError("the fragment sets no metric")
    return metrics


def declared_version(vector: str | None, version: str | None) -> str | None:
    """The CVSS version a vector declares (its `CVSS:<v>` prefix, else the record's stated version); None with no vector."""
    if vector is None or not str(vector).strip():
        return None
    prefix = str(vector).strip().split("/")[0]
    if prefix.startswith("CVSS:"):
        return prefix[5:]
    return str(version).strip() if version is not None else ""


def _parse_vector(vector: str | None, version: str | None) -> tuple[str, dict[str, str]]:
    if vector is None or not str(vector).strip():
        raise Unscorable("no_vector", "the vulnerability carries no CVSS vector")
    text = str(vector).strip()
    parts = text.split("/")
    prefix = parts[0]
    declared = prefix[5:] if prefix.startswith("CVSS:") else None
    if declared is None:
        # A vector with no prefix is scored only when the record states its version.
        declared = str(version).strip() if version is not None else ""
        body = parts
    else:
        body = parts[1:]
    if declared not in SUPPORTED_VERSIONS:
        raise Unscorable("unsupported_version", f"CVSS version {declared or 'unstated'!s} is not 3.0 or 3.1")
    metrics: dict[str, str] = {}
    for part in body:
        key, sep, value = part.partition(":")
        if not sep or not key or not value or key in metrics:
            raise Unscorable("malformed_vector", f"{part!r} is not a metric, or repeats one")
        metrics[key] = value
    for key in _BASE_KEYS:
        if metrics.get(key) not in _BASE_VALUES[key]:
            raise Unscorable("malformed_vector", f"Base metric {key} is missing or has a value it cannot take")
    for key, value in metrics.items():
        if key in _BASE_KEYS:
            continue
        allowed = _TEMPORAL_VALUES.get(key) or ENVIRONMENTAL_VALUES.get(key)
        if allowed is None or value not in allowed:
            raise Unscorable("malformed_vector", f"{key}:{value} is not a metric of CVSS {declared}")
    return declared, metrics


def _base_score(m: dict[str, str], version: str) -> float:
    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    privileges = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * privileges * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return roundup(min(total, 10), version)


def base_score(vector: str | None, version: str | None) -> float:
    """The Base score of a finding's vector, for a row to show beside a level the Base score did not decide.

    Raises `Unscorable` as `environmental_score` does.
    """
    declared, m = _parse_vector(vector, version)
    return _base_score(m, declared)


def environmental_score(vector: str | None, version: str | None, fragment: str) -> Score:
    """Score a finding's CVSS vector with an asset's Environmental fragment.

    Only the fragment supplies Environmental metrics. A metric it does not set (or sets to ``X``) is Not Defined: a
    modified metric takes the vector's Base metric and a requirement is Medium. An Environmental metric the finding's
    own vector carries is validated and then ignored, whether or not the fragment sets that metric: the asset's stamp
    is what the provider attests for the asset, and a scanner's vector must not move it. Raises `Unscorable` for a vector
    that cannot be scored and `FragmentError` for a fragment that cannot be read.
    """
    asset = parse_fragment(fragment)
    declared, m = _parse_vector(vector, version)

    def effective(env_key: str, base_key: str | None) -> str:
        value = asset.get(env_key, "X")
        if value == "X" and base_key is not None:
            return m[base_key]
        return value

    scope = effective("MS", "S")
    changed = scope == "C"
    miss = min(
        1
        - (1 - _REQUIREMENT[effective("CR", None)] * _CIA[effective("MC", "C")])
        * (1 - _REQUIREMENT[effective("IR", None)] * _CIA[effective("MI", "I")])
        * (1 - _REQUIREMENT[effective("AR", None)] * _CIA[effective("MA", "A")]),
        0.915,
    )
    if not changed:
        impact = 6.42 * miss
    elif declared == "3.0":
        impact = 7.52 * (miss - 0.029) - 3.25 * (miss - 0.02) ** 15
    else:
        impact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
    privileges = (_PR_CHANGED if changed else _PR_UNCHANGED)[effective("MPR", "PR")]
    exploitability = (
        8.22 * _AV[effective("MAV", "AV")] * _AC[effective("MAC", "AC")] * privileges * _UI[effective("MUI", "UI")]
    )
    if impact <= 0:
        score = 0.0
    else:
        total = 1.08 * (impact + exploitability) if changed else impact + exploitability
        # Temporal metrics are Not Defined (1), so the outer Roundup of the specification leaves the value as it is.
        score = roundup(roundup(min(total, 10), declared), declared)

    base_part = "/".join(f"{key}:{m[key]}" for key in _BASE_KEYS)
    env_part = "/".join(f"{key}:{asset[key]}" for key in ENVIRONMENTAL_VALUES if asset.get(key, "X") != "X")
    return Score(
        version=declared,
        base_score=_base_score(m, declared),
        environmental_score=score,
        environmental_vector=f"CVSS:{declared}/{base_part}/{env_part}",
        band=band_of(score),
    )
