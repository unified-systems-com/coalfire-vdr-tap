"""The walk-through of one rated exposure (`req-coalfire-vdr-finding`). Pure: no Django, no grid.

`build` takes one `coalfire-pain` row and returns its breakdown (one named field to a line) and the nine steps of its
rating, in order. Every figure is the row's own; nothing is computed here. A step whose input is missing says so and
names the setting that supplied the level.
"""

from __future__ import annotations

from typing import Any

PAPER = "Coalfire's PAIN whitepaper (September 2026)"
FOUND_AT = {"program": "the program", "host": "the host", "group": "a host group the host belongs to"}
UNSCORABLE = {
    "no_vector": "the vulnerability record carries no CVSS vector",
    "unsupported_version": "the vector is not CVSS 3.0 or 3.1",
    "malformed_vector": "the vector does not parse",
}
STEP_TITLES = (
    "The vulnerability and its Base vector",
    "The asset's Environmental metrics",
    "The Environmental score and its band",
    "The asset's criticality",
    "The calibration cell",
    "The agencies affected",
    "The effect's level",
    "The N-level",
    "The deadline",
)


def _item(label: str, value: Any, assumed: bool = False) -> dict[str, Any]:
    return {"label": label, "value": "" if value is None else str(value), "assumed": assumed}


def _where(found_at: str | None, source: str | None) -> str:
    return f"stamp {source} on {FOUND_AT.get(found_at or '', found_at)}"


def _hours(hours: int | None) -> str:
    if hours is None:
        return "none published"
    days = hours / 24
    return f"{hours} hours ({days:g} days)"


def build(row: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """The breakdown and the nine steps of one `coalfire-pain` row."""
    missing = list(row.get("missing") or [])
    configured = row.get("effect") is None
    setting_level = f"the setting default_n_rating ({row.get('default_n_rating')})"
    no_metrics = "environmental_metrics" in missing
    no_vector = "cvss_vector" in missing
    no_criticality = "criticality" in missing
    unstated = bool(row.get("agency_scope_unstated"))
    steps: list[dict[str, Any]] = []

    def step(
        summary: str,
        detail: str,
        inputs: list[dict[str, Any]],
        results: list[dict[str, Any]],
        *,
        missing_input: str | None = None,
    ) -> None:
        number = len(steps) + 1
        steps.append(
            {
                "step": number,
                "title": STEP_TITLES[number - 1],
                "summary": summary,
                "detail": detail,
                "inputs": inputs,
                "results": results,
                "missing": missing_input,
            }
        )

    # 1. The vulnerability and its Base vector.
    reason = UNSCORABLE.get(row.get("unscorable_reason") or "", row.get("unscorable_reason"))
    fallback = row.get("cvss_fallback") or None
    instead = (
        f" Its own vector is not CVSS 3.0 or 3.1, so the CVSS {fallback.get('version')} rating "
        f"{fallback.get('source_key')} by {fallback.get('issuer') or fallback.get('source')} is scored instead, the "
        f"first source listed in the setting cvss_fallback_sources that rates it."
        if fallback
        else ""
    )
    step(
        f"The finding concerns {row.get('vulnerability') or 'a vulnerability the grid cannot name'}."
        + instead
        + (f" It cannot be scored: {reason}. The level comes from {setting_level}." if no_vector else ""),
        f"The method starts from the CVSS vector on the vulnerability record. The Base score is shown and never rates: {PAPER} "
        "names rating from the Base score as its first pitfall. This plugin scores CVSS 3.0 and 3.1 vectors only.",
        [
            _item("Vulnerability", row.get("vulnerability")),
            _item("CVSS vector", row.get("cvss_vector")),
            _item("CVSS version", row.get("cvss_version")),
            *([_item("CVSS scored instead", f"{fallback.get('version')} {fallback.get('vector')} ({fallback.get('source_key')})")] if fallback else []),
        ],
        [_item("Base score", row.get("base_score"))],
        missing_input="cvss_vector" if no_vector else None,
    )
    # 2. The asset's Environmental metrics.
    step(
        f"No Environmental metrics stamp describes this asset, so no Environmental score is computed. The level comes from {setting_level}."
        if no_metrics
        else f"The asset's Environmental metrics are {row.get('environmental_metrics')}, from {_where(row.get('environmental_found_at'), row.get('environmental_source'))}.",
        "Environmental metrics say what the provider knows about the asset that the scanner does not: its confidentiality, "
        "integrity and availability requirements, and any Base metric that differs on this asset. A stamp on the program is "
        "read first, then one on the host, then one on a group the host belongs to. Only the stamp supplies them; "
        "Environmental metrics in the finding's own vector are ignored.",
        [
            _item("Environmental metrics", row.get("environmental_metrics"), no_metrics),
            _item("Found at", row.get("environmental_found_at")),
            _item("Stamp", row.get("environmental_source")),
        ],
        [_item("Rationale", row.get("environmental_rationale"))],
        missing_input="environmental_metrics" if no_metrics else None,
    )
    # 3. The Environmental score and its band.
    scored = row.get("environmental_score") is not None
    step(
        f"With those metrics the vector scores {row.get('environmental_score')}, in the {row.get('band')} band."
        if scored
        else "No Environmental score was computed, so there is no band.",
        "The score is the CVSS specification's Environmental equations for the vector's version (section 7.3), with the "
        "stamp's metrics appended. The bands are the paper's: Low 0.1 to 3.9, Medium 4.0 to 6.9, High 7.0 to 8.9, Critical 9.0 to 10.0.",
        [_item("Scored vector", row.get("environmental_vector"))],
        [
            _item("Environmental score", row.get("environmental_score"), not scored),
            _item("Severity band", row.get("band"), not scored),
        ],
        missing_input=None if scored else ("cvss_vector" if no_vector else "environmental_metrics"),
    )
    # 4. The asset's criticality.
    step(
        f"No criticality stamp describes this asset. The level comes from {setting_level}."
        if no_criticality
        else f"The asset's criticality is {row.get('criticality')}, from {_where(row.get('criticality_found_at'), row.get('criticality_source'))}.",
        "Criticality is how much the provider's customers depend on the asset: low, moderate or high, with a stated basis. "
        "It is read in the same order: program, then host, then host group. A lower level never overrides a higher one.",
        [
            _item("Criticality", row.get("criticality"), no_criticality),
            _item("Found at", row.get("criticality_found_at")),
            _item("Stamp", row.get("criticality_source")),
        ],
        [_item("Basis", row.get("criticality_basis"))],
        missing_input="criticality" if no_criticality else None,
    )
    # 5. The calibration cell.
    step(
        f"No cell is read: {', '.join(missing)} missing."
        if configured
        else f"Criticality {row.get('criticality')} and the {row.get('band')} band give the effect {row.get('effect')}.",
        f"The calibration table ({PAPER}, Figure 3) gives a customer effect for each criticality and severity band. It is data "
        "on the grid, so the provider can read and change it.",
        [
            _item("Criticality", row.get("criticality"), no_criticality),
            _item("Severity band", row.get("band"), not scored),
        ],
        [_item("Customer effect", row.get("effect"), configured)],
        missing_input=missing[0] if configured else None,
    )
    # 6. The agencies affected.
    scope_text = "one agency" if row.get("agency_scope") == "one" else "more than one agency"
    step(
        f"No agency scope stamp describes this asset, so the scope is {scope_text}, from the setting unstated_agency_scope."
        if unstated
        else f"An effect on this asset reaches {scope_text}, from {_where(row.get('agency_scope_found_at'), row.get('agency_scope_source'))}.",
        "FedRAMP's table needs to know whether an effect reaches one agency or more than one. The grid holds no record of "
        "which agencies use which part of an offering, so it is a stamp; with no stamp the run configuration decides.",
        [
            _item("Agency scope", row.get("agency_scope"), unstated),
            _item("Found at", row.get("agency_scope_found_at")),
            _item("Stamp", row.get("agency_scope_source")),
        ],
        [_item("Rationale", row.get("agency_scope_rationale"))],
        missing_input="agency_scope" if unstated else None,
    )
    # 7. The effect's level.
    step(
        "No effect was found, so no row of the table is read."
        if configured
        else f"The effect {row.get('effect')} with {scope_text} affected is {row.get('pain')}.",
        "FedRAMP's rule VER-EVA-EPA gives the N-level for a customer effect and an agency scope; the paper reproduces it as Figure 2.",
        [
            _item("Customer effect", row.get("effect"), configured),
            _item("Agency scope", row.get("agency_scope"), unstated),
        ],
        [_item("Level from the table", None if configured else row.get("pain"), configured)],
        missing_input=missing[0] if configured else None,
    )
    # 8. The N-level.
    stored = row.get("stored_pain")
    stale = bool(row.get("stored_differs"))
    step(
        (
            f"The level is {row.get('pain')}, from {setting_level}, because {', '.join(missing)} is missing."
            if configured
            else f"The level is {row.get('pain')}."
        )
        + (
            f" The stored result is {stored or 'absent'}: the action has not run since something changed."
            if stale
            else ""
        ),
        "This is the level computed now, under the run configuration named. The stored result is what the evaluation action "
        "last wrote; deadlines and reports read the stored one.",
        [
            _item("Run configuration", f"{row.get('configuration_id')} v{row.get('configuration_version')}"),
            _item("Stored level", stored, stale),
            _item("Stored at", row.get("stored_evaluated_at")),
        ],
        [_item("N-level", row.get("pain"), configured)],
        missing_input=missing[0] if configured else None,
    )
    # 9. The deadline.
    step(
        f"For FedRAMP class {str(row.get('fedramp_class')).upper()} at {row.get('pain')}, the remediation timeframe is {_hours(row.get('deadline_hours'))}.",
        "The timeframe is the base's, from FedRAMP's remediation table. The Coalfire method has no rule for likely exploitable "
        "or internet reachable, so both are read as the worst case.",
        [
            _item("FedRAMP class", row.get("fedramp_class")),
            _item("N-level", row.get("pain")),
            _item("Exposure column", row.get("exposure_column"), True),
        ],
        [_item("Timeframe", _hours(row.get("deadline_hours")))],
    )

    breakdown = [
        {**_item("Vulnerability", row.get("vulnerability")), "step": 1},
        {**_item("Base score", row.get("base_score")), "step": 1},
        {**_item("Environmental metrics", row.get("environmental_metrics"), no_metrics), "step": 2},
        {**_item("Environmental score", row.get("environmental_score"), not scored), "step": 3},
        {**_item("Severity band", row.get("band"), not scored), "step": 3},
        {**_item("Criticality", row.get("criticality"), no_criticality), "step": 4},
        {**_item("Customer effect", row.get("effect"), configured), "step": 5},
        {**_item("Agency scope", row.get("agency_scope"), unstated), "step": 6},
        {**_item("N-level", row.get("pain"), configured), "step": 8},
        {**_item("Stored level", stored, stale), "step": 8},
        {**_item("Timeframe", _hours(row.get("deadline_hours"))), "step": 9},
    ]
    return {"breakdown": breakdown, "steps": steps}
