"""The method's rows, computed when a page loads (`req-coalfire-vdr-search`).

Three `module` Search runners: `coalfire-pain` (one row per open exposure with every intermediate of its rating),
`coalfire-assets` (one row per stamped program, host or host group) and `coalfire-summary` (counts of the pain rows,
for charts and cards). They read through `tap_grid.gryphon.read_scope` with the caller's ``db_alias``, share one
computation with the action (`method.rate_rows`) and store nothing.

Each takes ``configuration_id``, required: the `coalfire_eval` run configuration whose settings it rates with, so a
page never shows a level the action would not write under that configuration. A row also carries the level the action
last stored and ``stored_differs``, true when the stored result, which deadlines and reports use, is not the one the
action would write now under that configuration (its level, rationale, defaults or configuration differ, or there is none). `coalfire-pain` takes ``fedramp_class``, required, with no default: the paper assumes Class C,
and it is the instance's Search node that says so.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from tap_plugin.fedramp_20x_vdr.deadlines import CLASSES, deadline_hours
from tap_plugin.fedramp_20x_vdr.exposures import evaluation_key, exposure_key, open_exposure_rows
from tap_plugin.fedramp_20x_vdr.levels import exposure_column
from tap_plugin.fedramp_20x_vdr.models.vdr_evaluation import VdrEvaluation

from tap_grid.gryphon import read_scope
from tap_grid.models import Search

from ..method import Rated, rate_rows
from ..models._stamp import STAMPS_HOST_EDGE, STAMPS_HOST_GROUP_EDGE, STAMPS_PROGRAM_EDGE
from ..models.agency_scope import AgencyScope
from ..models.coalfire_criticality import CoalfireCriticality
from ..models.environmental_metrics import EnvironmentalMetrics
from ..rating import CRITICALITIES, DEFAULT_N_RATING, EFFECTS, LEVELS, SCOPES, UNSTATED_AGENCY_SCOPE

SCHEME = "coalfire"
EVAL_ACTION = "coalfire_vdr:coalfire_eval"

_ID = {"type": "string", "minLength": 1}
_CONFIGURATION = {
    **_ID,
    "description": "The coalfire_eval run configuration whose settings the rows are rated with (required).",
}
_FINDING_SOURCE = {**_ID, "description": "Limit the rows to exposures whose finding has this source."}
_MAX_RESULTS = {"type": "integer", "minimum": 1, "description": "Return at most this many rows; every row when absent."}
PAIN_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["configuration_id", "fedramp_class"],
    "properties": {
        "configuration_id": _CONFIGURATION,
        "fedramp_class": {
            "type": "string",
            "enum": [*CLASSES, *(c.upper() for c in CLASSES)],
            "description": "The FedRAMP class the deadline is read for (required; no default); upper case reads as lower.",
        },
        "entity_id": {**_ID, "description": "Limit the rows to one finding."},
        "finding_source": _FINDING_SOURCE,
        "max_results": _MAX_RESULTS,
    },
}
ASSETS_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["configuration_id"],
    "properties": {"configuration_id": _CONFIGURATION, "max_results": _MAX_RESULTS},
}
SUMMARY_VIEWS = ("by_pain", "by_effect", "by_missing")
SUMMARY_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["configuration_id", "fedramp_class", "view"],
    "properties": {
        "configuration_id": _CONFIGURATION,
        "fedramp_class": PAIN_INPUT_SCHEMA["properties"]["fedramp_class"],
        "finding_source": _FINDING_SOURCE,
        "view": {"type": "string", "enum": list(SUMMARY_VIEWS), "description": "Which count to return (required)."},
    },
}
#: The effect shown for a row rated with the configured level, and the missing-input label of a row that lacks none.
NO_EFFECT = "none"
NOTHING_MISSING = "none"


def check_inputs(inputs: dict[str, Any], schema: dict[str, Any]) -> None:
    """Refuse an unknown input, a missing required one or a value of the wrong kind, naming the input.

    A `fedramp_class` given in upper case (`A` to `D`) is lower-cased in ``inputs`` first (George, Q209c), so every
    reader after this check sees one spelling.
    """
    props = schema["properties"]
    if isinstance(inputs.get("fedramp_class"), str) and inputs["fedramp_class"].lower() in CLASSES:
        inputs["fedramp_class"] = inputs["fedramp_class"].lower()
    unknown = sorted(set(inputs) - set(props))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    for name in schema["required"]:
        if inputs.get(name) in (None, ""):
            raise ValueError(f"{name} must be given")
    for name, value in inputs.items():
        if value is None:
            continue
        prop = props[name]
        if prop["type"] == "integer":
            if isinstance(value, bool) or not isinstance(value, int) or value < prop.get("minimum", value):
                raise ValueError(f"{name} must be an integer of at least {prop.get('minimum')}")
        elif not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty string")
        if "enum" in prop and value not in prop["enum"]:
            raise ValueError(f"{name} must be one of {', '.join(prop['enum'])}")


def configuration(configuration_id: str, *, db_alias: str) -> dict[str, Any]:
    """The settings, id and version of one `coalfire_eval` run configuration; refused when it is not one."""
    from tap_cares.models import Action, RunConfiguration

    scope = read_scope.DEFAULT_SCOPE
    action = (
        read_scope.node_relation(scope, Action, db_alias=db_alias)
        .filter(action_registry=EVAL_ACTION)
        .values_list("entity_id", flat=True)
        .first()
    )
    chosen = (
        read_scope.node_relation(scope, RunConfiguration, db_alias=db_alias).filter(entity_id=configuration_id).first()
    )
    configures = (
        chosen is not None
        and action is not None
        and read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type="CONFIGURES", from_entity_id=chosen.entity_id, to_entity_id=action)
        .exists()
    )
    if chosen is None or not configures:
        raise ValueError(f"configuration_id {configuration_id} is not a run configuration of {EVAL_ACTION}")
    version = (
        read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk=chosen.entity_id)
        .values_list("version", flat=True)
        .first()
    )
    return {
        "id": str(chosen.entity_id),
        "version": version,
        "name": chosen.get_name(),
        "settings": dict(chosen.settings or {}),
    }


def _stored(*, db_alias: str) -> dict[tuple[str, ...], Any]:
    """The scheme's stored evaluations, by exposure key."""
    return {
        exposure_key(row): row
        for row in read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrEvaluation, db_alias=db_alias).filter(
            scheme=SCHEME
        )
    }


def _differs(result: Rated, stored: Any | None, config: dict[str, Any]) -> bool:
    """Whether the stored evaluation is not the one the action would write now under this configuration.

    True when there is none, and when any field the action writes differs: the level, the rationale (which states
    every intermediate and each deciding stamp), the documented defaults, or the configuration and its version. So a
    changed stamp, table row or configuration shows even when the level comes out the same (`req-coalfire-vdr-search-7`).
    """
    from ..actions.coalfire_eval import CoalfireEvalAction

    if stored is None:
        return True
    wanted = CoalfireEvalAction._fields(result, {"id": config["id"], "version": config["version"]})  # noqa: SLF001
    for name, value in wanted.items():
        have = getattr(stored, name)
        if name == "run_configuration_id":
            have = None if have is None else str(have)
        if have != value:
            return True
    return False


def _decided(decided: Any, text_field: str) -> dict[str, Any]:
    if decided is None:
        return {"stamp_id": None, "source": None, "found_at": None, "text": None}
    stamp = decided.stamp
    return {
        "stamp_id": decided.stamp_id,
        "source": f"{stamp.source}/{stamp.stamp_key}",
        "found_at": decided.found_at,
        "text": getattr(stamp, text_field),
    }


def pain_row(
    result: Rated, stored: Any | None, config: dict[str, Any], fedramp_class: str, *, db_alias: str
) -> dict[str, Any]:
    """One `coalfire-pain` row from a rated exposure: every field of the record, one name each."""
    x, r, resolved = result.row, result.rating, result.resolved
    criticality = _decided(resolved.criticality, "basis")
    metrics = _decided(resolved.environmental_metrics, "rationale")
    scope = _decided(resolved.agency_scope, "rationale")
    stored_pain = getattr(stored, "pain", None) or None
    evaluated_at = getattr(stored, "evaluated_at", None)
    # The method rates PAIN only; its row takes the worst-case column, as before (the base's analysis records are not
    # read here yet).
    column = exposure_column(None, None)
    return {
        "exposure_id": x["exposure_id"],
        "finding_id": x.get("finding_id"),
        "finding": x.get("name"),
        "vuln_id": x.get("vuln_id"),
        "vulnerability": getattr(result.vulnerability, "vuln_id", None),
        "component_id": x.get("component_id"),
        "component": x.get("component"),
        "owner_kind": x.get("owner_kind"),
        "owner_id": x.get("owner_id"),
        "owner": x.get("owner"),
        "host_id": x.get("host_id"),
        "host": x.get("host"),
        "container_id": x.get("container_id"),
        "container": x.get("container"),
        "pain": r.pain,
        "effect": r.effect,
        "criticality": r.criticality,
        "criticality_basis": criticality["text"],
        "criticality_source": criticality["source"],
        "criticality_found_at": criticality["found_at"],
        "cvss_vector": getattr(result.vulnerability, "cvss_vector", None) or None,
        "cvss_version": getattr(result.vulnerability, "cvss_version", None) or None,
        # The CVSS 3.x rating scored in place of a vector of another version (`req-coalfire-vdr-cvss-fallback`), or None.
        "cvss_fallback": result.cvss_fallback.as_dict() if result.cvss_fallback is not None else None,
        "base_score": r.base_score,
        "environmental_metrics": getattr(getattr(resolved.environmental_metrics, "stamp", None), "metrics", None),
        "environmental_rationale": metrics["text"],
        "environmental_source": metrics["source"],
        "environmental_found_at": metrics["found_at"],
        "environmental_score": r.environmental_score,
        "environmental_vector": r.environmental_vector,
        "band": r.band,
        "agency_scope": r.scope,
        "agency_scope_unstated": r.scope_unstated,
        "agency_scope_rationale": scope["text"],
        "agency_scope_source": scope["source"],
        "agency_scope_found_at": scope["found_at"],
        "missing": list(r.missing),
        "unscorable_reason": r.unscorable_reason,
        "defaults_used": list(r.defaults_used),
        "calibration_cell_id": result.cell_id,
        "effect_level_id": result.effect_id,
        "stored_pain": stored_pain,
        "stored_evaluated_at": evaluated_at.isoformat() if evaluated_at else None,
        "stored_configuration_id": str(stored.run_configuration_id)
        if getattr(stored, "run_configuration_id", None)
        else None,
        "stored_configuration_version": getattr(stored, "run_configuration_version", None),
        "stored_differs": _differs(result, stored, config),
        "configuration_id": config["id"],
        "configuration_version": config["version"],
        DEFAULT_N_RATING: config["settings"].get(DEFAULT_N_RATING),
        UNSTATED_AGENCY_SCOPE: config["settings"].get(UNSTATED_AGENCY_SCOPE),
        "fedramp_class": fedramp_class,
        "exposure_column": column,
        "deadline_hours": deadline_hours(fedramp_class, r.pain, column, db_alias=db_alias),
    }


def pain_rows(inputs: dict[str, Any], *, db_alias: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Every `coalfire-pain` row for the inputs, in the base's stable order, and the configuration they were rated with."""
    config = configuration(inputs["configuration_id"], db_alias=db_alias)
    exposures = open_exposure_rows(db_alias, finding_id=inputs.get("entity_id"))
    if inputs.get("finding_source"):
        # The exposure's key carries its finding's source, so the rows are narrowed before anything is rated.
        exposures = [x for x in exposures if x["finding_source"] == inputs["finding_source"]]
    rated = rate_rows(exposures, config["settings"], db_alias=db_alias)
    stored = _stored(db_alias=db_alias)

    def key(x: dict[str, Any]) -> tuple[str, ...]:
        return tuple(str(v) for k, v in evaluation_key(x, SCHEME).items() if k != "scheme")

    rows = [
        pain_row(result, stored.get(key(x)), config, inputs["fedramp_class"], db_alias=db_alias)
        for x, result in zip(exposures, rated, strict=True)
    ]
    return rows, config


def _envelope(everything: list[dict[str, Any]], limit: int | None, config: dict[str, Any] | None) -> dict[str, Any]:
    rows = everything if limit is None else everything[:limit]
    warnings: dict[str, list[str]] = {}
    if len(everything) > len(rows):
        warnings["rows_omitted"] = [
            f"{len(everything) - len(rows)} of {len(everything)} rows were left out; max_results is {limit}"
        ]
    info: dict[str, Any] = {"row_count": len(rows), "total_rows": len(everything)}
    if config is not None:
        info["configuration"] = {k: config[k] for k in ("id", "version", "name", "settings")}
    return {"nodes": [], "edges": [], "rows": rows, "info": info, "warnings": warnings}


def coalfire_pain(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """One row per open exposure, with the rating, every intermediate, the stored level and the deadline.

    req-coalfire-vdr-search
    """
    check_inputs(inputs, PAIN_INPUT_SCHEMA)
    rows, config = pain_rows(inputs, db_alias=db_alias)
    return _envelope(rows, inputs.get("max_results"), config)


def coalfire_summary(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """Counts of the `coalfire-pain` rows, each view summing to the number of those rows (`req-coalfire-vdr-search-6`).

    ``by_pain``: one row for each N-level. ``by_effect``: one row for each customer effect and one, ``none``, for the
    rows rated with the configured level. ``by_missing``: one row for each combination of missing inputs that occurs,
    and ``none`` for the rated rows. Each row is ``key``, ``rows`` and ``percent``.
    """
    check_inputs(inputs, SUMMARY_INPUT_SCHEMA)
    rows, config = pain_rows({k: v for k, v in inputs.items() if k != "view"}, db_alias=db_alias)
    view = inputs["view"]
    if view == "by_pain":
        counts = Counter(r["pain"] for r in rows)
        keys: list[str] = list(LEVELS)
    elif view == "by_effect":
        counts = Counter(r["effect"] or NO_EFFECT for r in rows)
        keys = [*EFFECTS, NO_EFFECT]
    else:
        counts = Counter("+".join(r["missing"]) or NOTHING_MISSING for r in rows)
        keys = [NOTHING_MISSING, *sorted(k for k in counts if k != NOTHING_MISSING)]
    out = [
        {
            "key": key,
            "rows": counts.get(key, 0),
            "percent": round(100 * counts.get(key, 0) / len(rows), 1) if rows else None,
        }
        for key in keys
    ]
    envelope = _envelope(out, None, config)
    envelope["info"]["pain_rows"] = len(rows)
    return envelope


def coalfire_assets(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """One row per stamped program, host or host group: what each kind of stamp says of it, and which kinds it lacks.

    Row: ``asset_id``, ``asset``, ``asset_type``, ``criticality`` and ``criticality_basis``, ``environmental_metrics``
    and ``environmental_rationale``, ``agency_scope`` and ``agency_scope_rationale``, ``stamps`` (how many point at it)
    and ``missing``. Where an asset carries several stamps of a kind, the higher criticality and ``more_than_one``
    are shown, as resolution reads them, and every Environmental fragment is listed, since which one decides depends
    on the finding.
    """
    check_inputs(inputs, ASSETS_INPUT_SCHEMA)
    config = configuration(inputs["configuration_id"], db_alias=db_alias)
    scope = read_scope.DEFAULT_SCOPE
    pairs = [
        (str(stamp), str(target))
        for stamp, target in read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type__in=[STAMPS_PROGRAM_EDGE, STAMPS_HOST_EDGE, STAMPS_HOST_GROUP_EDGE])
        .values_list("from_entity_id", "to_entity_id")
    ]
    stamp_ids = sorted({stamp for stamp, _ in pairs})
    by_kind: dict[str, dict[str, Any]] = {}
    for kind, model in (
        ("criticality", CoalfireCriticality),
        ("metrics", EnvironmentalMetrics),
        ("scope", AgencyScope),
    ):
        by_kind[kind] = {
            str(row.entity_id): row
            for row in read_scope.node_relation(scope, model, db_alias=db_alias).filter(entity_id__in=stamp_ids)
        }
    on: dict[str, dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
    for stamp, target in sorted(pairs):
        for kind, rows in by_kind.items():
            if stamp in rows:
                on[target][kind].append(rows[stamp])
    assets = {
        str(pk): (name or "", entity_type)
        for pk, name, entity_type in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk__in=sorted(on))
        .values_list("pk", "name", "entity_type")
    }
    out: list[dict[str, Any]] = []
    for asset_id in sorted(assets, key=lambda a: (assets[a][1], assets[a][0], a)):
        kinds = on[asset_id]
        criticality = max(kinds["criticality"], key=lambda s: CRITICALITIES.index(s.level), default=None)
        agency = max(kinds["scope"], key=lambda s: SCOPES.index(s.scope), default=None)
        metrics = kinds["metrics"]
        missing = [
            name
            for name, present in (
                ("criticality", criticality),
                ("environmental_metrics", metrics),
                ("agency_scope", agency),
            )
            if not present
        ]
        out.append(
            {
                "asset_id": asset_id,
                "asset": assets[asset_id][0],
                "asset_type": assets[asset_id][1],
                "criticality": getattr(criticality, "level", None),
                "criticality_basis": getattr(criticality, "basis", None),
                "environmental_metrics": [s.metrics for s in metrics],
                "environmental_rationale": [s.rationale for s in metrics],
                "agency_scope": getattr(agency, "scope", None),
                "agency_scope_rationale": getattr(agency, "rationale", None),
                "stamps": sum(len(v) for v in kinds.values()),
                "missing": missing,
            }
        )
    return _envelope(out, inputs.get("max_results"), config)
