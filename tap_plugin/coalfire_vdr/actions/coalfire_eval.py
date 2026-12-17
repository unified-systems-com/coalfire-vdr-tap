"""The Coalfire evaluation action: one `vdr_evaluation` of scheme ``coalfire`` for every open exposure
(`req-coalfire-vdr-eval`).

An action (`req-tap-cares-action-shape`): its input is on the grid and its output goes to the grid. It reads the open
exposures `fedramp_20x_vdr` keeps (`open_exposure_rows`), rates each with the method (`method.rate_rows`, the same
computation the Searches use) under its run configuration's two settings, and writes the result in the base's one
shape: ``pain`` (the N-level), ``evaluator``, ``evaluated_at`` (the run's time), a short ``rationale``, the documented
defaults the level rests on (``method_defaults``) and the run configuration that wrote it, with the
``EVALUATES_EXPOSURE`` edge and one ``CITES_INPUT`` edge, ``factors: ["pain"]``, to each record the level was computed
from. ``likely_exploitable`` and ``internet_reachable`` are never written: the method has no rule for either, and the
base reads null as the worst case.

**Safe to run again.** The evaluation is a persistent node keyed by its exposure and the scheme. A run reads what the
grid holds, works out what should exist and sends only the evaluations that differ (a field, a citation, a missing
edge, or an evaluation made before its exposure last opened), so a second run over an unchanged grid submits nothing.
An update carries the version read; if another writer changed the row since, that batch is refused whole, the run
fails and the next run repairs it. It never writes an exposure, an evaluation of another scheme, or the evaluation of
a closed exposure.

**Several configurations.** Any number may exist and no run refuses because another does. Two runs never interleave
(`OVERLAP_ACROSS_CONFIGURATIONS = False`). An exposure has one evaluation of the scheme, so the last run's
configuration is the one every evaluation it re-sends carries (`req-coalfire-vdr-eval-10`).

It names no secret, makes no outbound call and stores no file.

Spec: specs/spec-coalfire-vdr-v0.md (req-coalfire-vdr-eval).
"""

from __future__ import annotations

import datetime
import uuid
from datetime import timedelta
from typing import Any, ClassVar

from tap_plugin.fedramp_20x_vdr.exposures import evaluation_key, exposure_key, open_exposure_rows
from tap_plugin.fedramp_20x_vdr.methods import METHOD_INPUT_EDGE, registered_method
from tap_plugin.fedramp_20x_vdr.models.vdr_evaluation import VdrEvaluation
from tap_plugin.fedramp_20x_vdr.models.vdr_exposure import VdrExposure

from tap_cares.actions import NO_SECRETS, NO_SELF_TEST, ActionBase
from tap_grid.gryphon import read_scope

from ..fallback import CVSS_FALLBACK_SOURCES, OWN_VECTOR_NOT_3X, SOURCE_PATTERN
from ..method import Rated, RatingError, rate_rows
from ..rating import DEFAULT_N_RATING, LEVELS, SCOPES, UNSTATED_AGENCY_SCOPE

#: The scheme this method writes, and the evaluator it registers and writes.
SCHEME = "coalfire"
EVALUATOR = "coalfire_vdr"
#: The action's registration, which `register_method` names as the scheme's writer.
ACTION_SCOPE = "coalfire_vdr"
ACTION_KEY = "coalfire_eval"
#: The names an evaluation may put in `method_defaults`: the two settings a level can rest on.
DOCUMENTED_DEFAULTS = (DEFAULT_N_RATING, UNSTATED_AGENCY_SCOPE)
FACTOR = "pain"
#: The two factors the method has no rule for, sent as null on every write: an import changes only the fields it is
#: given, so leaving them out would keep a value another writer had set (`req-coalfire-vdr-eval-4`).
_UNSET: dict[str, None] = {"likely_exploitable": None, "internet_reachable": None}

EVALUATION_TYPE = "fedramp_20x_vdr__vdr_evaluation"
EVALUATES_EDGE = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
BATCH_SOURCE = "plugins.coalfire_vdr.actions.coalfire_eval"
NODE_DIMENSIONS = {"fedramp.rule": "vdr", "vdr.scheme": SCHEME}
CITE_DIMENSIONS = {"fedramp.rule": "vdr"}
#: The most rows (nodes, edges and edge deletions) one batch carries. Core takes a lock per natural key a batch
#: writes and holds them all until the batch commits, so one batch for a whole run fails once the grid is big enough.
#: The bound is the one the owner ruled for qualys's chunked write (2026-11-23) and `stackarmor_vdr` uses; an
#: evaluation's rows are never split. Each batch is its own transaction.
CHUNK_ROWS = 2000

CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://github.com/unified-systems-com/coalfire-vdr-tap/schemas/coalfire_eval.config.v2.json",
    "title": "Coalfire VDR evaluations",
    "description": "The choices the Coalfire method leaves to the provider. None has a default: the paper's "
    "N3 fits an effect on one agency, which a multi-tenant offering rarely is.",
    "type": "object",
    "additionalProperties": False,
    "required": [DEFAULT_N_RATING, UNSTATED_AGENCY_SCOPE, CVSS_FALLBACK_SOURCES],
    "properties": {
        DEFAULT_N_RATING: {
            "type": "string",
            "title": "Level when an input is missing",
            "description": "The N-level of an exposure the method cannot rate: its asset has no criticality, no "
            "Environmental metrics, or its vulnerability has no CVSS 3.0 or 3.1 vector. Every evaluation that used "
            "it names the missing input.",
            "enum": list(LEVELS),
        },
        UNSTATED_AGENCY_SCOPE: {
            "type": "string",
            "title": "Agency scope when an asset states none",
            "description": "Whether an effect on an asset with no agency scope stamp reaches one agency or more "
            "than one.",
            "enum": list(SCOPES),
        },
        CVSS_FALLBACK_SOURCES: {
            "type": "array",
            "title": "CVSS 3.x fallback sources",
            "description": "When a vulnerability's own CVSS vector is not 3.0 or 3.1 (a 4.0 or 2.0 primary), the rating "
            "issuers whose own CVSS 3.x rating of the same CVE may be scored instead, in order: CSAF:<namespace> or "
            "CNA:<orgId>. The first with a current 3.x rating is used, 3.1 before 3.0. Required, no default; [] uses "
            "none.",
            "items": {"type": "string", "pattern": SOURCE_PATTERN},
            "uniqueItems": True,
        },
    },
}


def _require_cvss_fallback_sources(settings: dict[str, Any]) -> dict[str, Any]:
    """Step 1->2: version 2 adds ``cvss_fallback_sources``, which nothing may default (George, Q209a; explicit over
    silent, Q85c). A version 1 configuration is refused until an operator declares it ([] for none) and saves it at 2."""
    raise ValueError(
        f"declare {CVSS_FALLBACK_SOURCES} (an ordered list of CSAF:<namespace> or CNA:<orgId>, [] for none); "
        "version 2 has no default for it"
    )

_SITE_NOT_REGISTERED = "c0a1"
_SITE_CANNOT_RATE = "c0a2"
_SITE_NOTHING_TO_DO = "c0a3"
_SITE_BATCH_SUBMITTED = "c0a4"


class CoalfireEvalError(RuntimeError):
    """The run cannot write a result that would count; nothing was submitted."""


class CoalfireEvalAction(ActionBase):
    """Rate every open exposure with the Coalfire method and keep its evaluation of scheme ``coalfire`` current."""

    ACTION_VERSION: ClassVar[int] = 1
    # Approved by the owner on 2026-12-11 ("61: 30 minutes"), from the runs measured for req-coalfire-vdr-eval-11: the
    # slowest, a re-send of every evaluation at 20,000 open exposures, took 648 s.
    DEADLINE: ClassVar[timedelta] = timedelta(minutes=30)
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = CONFIG_SCHEMA
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 2
    CONFIG_MIGRATIONS: ClassVar[dict[int, Any]] = {2: _require_cvss_fallback_sources}
    SECRETS: ClassVar[Any] = NO_SECRETS
    SELF_TEST: ClassVar[Any] = NO_SELF_TEST
    # One evaluation per exposure and scheme, whatever the configuration: two runs would race for it.
    OVERLAP_WITHIN_CONFIGURATION: ClassVar[bool] = False
    OVERLAP_ACROSS_CONFIGURATIONS: ClassVar[bool] = False

    db_alias: ClassVar[str] = "default"

    def act(self, ctx: Any) -> None:
        from tap_cares.run_report import Scope

        report = ctx.report
        scope = Scope("vdr_scheme", SCHEME)
        report.declare_scopes([scope])

        method = registered_method(SCHEME)
        if method is None or method.evaluator != EVALUATOR:
            report.error(
                _SITE_NOT_REGISTERED,
                "METHOD_NOT_REGISTERED",
                f"Scheme {SCHEME!r} is not registered to evaluator {EVALUATOR!r}, so nothing it wrote would count; "
                "nothing was submitted.",
            )
            raise CoalfireEvalError("The coalfire scheme is not registered to this method.")

        settings = dict(self.config.settings or {})
        configuration = {
            "id": str(self.config.run_configuration_entity_id),
            "version": int(self.config.run_configuration_version),
        }
        now = datetime.datetime.now(datetime.UTC)

        exposures = open_exposure_rows(self.db_alias)
        try:
            rated = rate_rows(exposures, settings, db_alias=self.db_alias)
        except RatingError as exc:
            report.error(
                _SITE_CANNOT_RATE,
                "CANNOT_RATE",
                f"The method cannot rate with what it was given: {exc}; nothing was submitted.",
            )
            raise CoalfireEvalError(str(exc)) from exc

        ids = [x["exposure_id"] for x in exposures]
        opened = self._opened_at(ids)
        held, held_cites, held_edges = self._held()

        changed: list[dict[str, Any]] = []
        removed = 0
        for x, result in zip(exposures, rated, strict=True):
            fields = self._fields(result, configuration)
            cites = set(result.cited)
            current = held.get(_exposure_key_of(x))
            if current is not None and self._unchanged(current, fields, cites, held_cites, held_edges, x, opened):
                continue
            stale: list[str] = []
            strays: list[str] = []
            if current is not None:
                evaluation_id = str(current.entity_id)
                stale = sorted(held_cites.get(evaluation_id, set()) - cites)
                # An evaluation judges one exposure: an EVALUATES edge to any other is removed.
                strays = sorted(held_edges.get(evaluation_id, set()) - {x["exposure_id"]})
            changed.append(
                {
                    "exposure": x,
                    "fields": fields,
                    "cites": sorted(cites),
                    "removals": stale,
                    "strays": strays,
                    "current": current,
                }
            )
            removed += len(stale)

        if not changed:
            summary = f"No changes: {len(exposures)} open exposure(s), every coalfire evaluation current."
            report.set_summary(summary)
            report.info(_SITE_NOTHING_TO_DO, "NOTHING_TO_DO", summary)
            report.scope_done(scope, "complete")
            return

        documents = _documents(changed, now)
        for document in documents:
            # One document per batch: GRIFT validates a whole document before it writes, and each batch commits when
            # submitted. A refusal raises and stops the rest; the next run sends what is still different.
            ctx.submit_grift(document)
        summary = (
            f"Sent {len(changed)} coalfire evaluation(s) of {len(exposures)} open exposure(s) in {len(documents)} "
            f"batch(es) under configuration {configuration['id']} v{configuration['version']}; removed {removed} "
            "citation(s) that no longer hold."
        )
        report.set_summary(summary)
        report.count("sent", len(changed))
        report.count("citations_removed", removed)
        report.info(
            _SITE_BATCH_SUBMITTED,
            "BATCH_SUBMITTED",
            summary,
            message_data={
                "sent": len(changed),
                "open_exposures": len(exposures),
                "citations_removed": removed,
                "batches": len(documents),
            },
        )
        report.scope_done(scope, "complete")

    # --- reads -------------------------------------------------------------------------------------------------------

    def _opened_at(self, exposure_ids: list[str]) -> dict[str, datetime.datetime | None]:
        """When each exposure was minted or last reopened; an evaluation made before it backs nothing in the base."""
        if not exposure_ids:
            return {}
        rows = read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrExposure, db_alias=self.db_alias).filter(
            entity_id__in=exposure_ids
        )
        return {str(entity_id): when for entity_id, when in rows.values_list("entity_id", "opened_at")}

    def _held(self) -> tuple[dict[tuple[str, ...], Any], dict[str, set[str]], dict[str, set[str]]]:
        """The coalfire evaluations held, by exposure key; the targets of their ``CITES_INPUT`` edges; and the
        exposures each one's ``EVALUATES_EXPOSURE`` edges point at, by evaluation. Only this scheme's evaluations are read (`req-coalfire-vdr-eval-6`)."""
        scope = read_scope.DEFAULT_SCOPE
        held = {
            exposure_key(row): row
            for row in read_scope.node_relation(scope, VdrEvaluation, db_alias=self.db_alias)
            .filter(scheme=SCHEME)
            .select_related("entity")
        }
        evaluation_ids = sorted(str(row.entity_id) for row in held.values())
        cites: dict[str, set[str]] = {}
        edges: dict[str, set[str]] = {}
        if evaluation_ids:
            for source, target, edge_type, properties in (
                read_scope.edge_relation(scope, db_alias=self.db_alias)
                .filter(edge_type__in=[METHOD_INPUT_EDGE, EVALUATES_EDGE], from_entity_id__in=evaluation_ids)
                .values_list("from_entity_id", "to_entity_id", "edge_type", "properties")
            ):
                if edge_type == EVALUATES_EDGE:
                    edges.setdefault(str(source), set()).add(str(target))
                elif list((properties or {}).get("factors") or ()) == [FACTOR]:
                    cites.setdefault(str(source), set()).add(str(target))
                else:
                    # An edge with other factors is not one this action writes: listed under a name no result
                    # cites, so the evaluation is re-sent and the edge rewritten.
                    cites.setdefault(str(source), set()).add(f"!{target}")
        return held, cites, edges

    # --- the result --------------------------------------------------------------------------------------------------

    @staticmethod
    def _fields(result: Rated, configuration: dict[str, Any]) -> dict[str, Any]:
        defaults = sorted(result.rating.defaults_used)
        unknown = sorted(set(defaults) - set(DOCUMENTED_DEFAULTS))
        if unknown:  # a name the base does not know would back nothing there; a defect here
            raise CoalfireEvalError(f"undocumented default(s) {', '.join(unknown)}")
        return {
            "pain": result.rating.pain,
            "evaluator": EVALUATOR,
            "rationale": rationale(result, configuration),
            "method_defaults": {FACTOR: defaults} if defaults else None,
            "run_configuration_id": configuration["id"],
            "run_configuration_version": configuration["version"],
        }

    @staticmethod
    def _unchanged(
        current: Any,
        fields: dict[str, Any],
        cites: set[str],
        held_cites: dict[str, set[str]],
        held_edges: dict[str, set[str]],
        x: dict[str, Any],
        opened: dict[str, datetime.datetime | None],
    ) -> bool:
        for name, value in fields.items():
            have = getattr(current, name)
            if name == "run_configuration_id":
                have = None if have is None else str(have)
            if have != value:
                return False
        if current.likely_exploitable is not None or current.internet_reachable is not None:
            return False  # the method sets neither (`req-coalfire-vdr-eval-4`)
        if current.evaluated_at is None:
            return False
        opened_at = opened.get(x["exposure_id"])
        if opened_at is not None and current.evaluated_at < opened_at:
            return False  # made before the exposure last opened: it backs nothing until evaluated again
        if held_edges.get(str(current.entity_id), set()) != {x["exposure_id"]}:
            return False  # its edge is missing, or it also points at an exposure that is not its own
        return held_cites.get(str(current.entity_id), set()) == cites


def _exposure_key_of(x: dict[str, Any]) -> tuple[str, ...]:
    """The exposure key of an `open_exposure_rows` row, as `exposure_key` gives it for a stored evaluation."""
    return tuple(str(v) for k, v in evaluation_key(x, SCHEME).items() if k != "scheme")


def _found(decided: Any) -> str:
    return f"stamp {decided.stamp.source}/{decided.stamp.stamp_key} at {decided.found_at}"


def rationale(result: Rated, configuration: dict[str, Any]) -> str:
    """A short human-readable why: every intermediate a reviewer needs to redo the level by hand, the stamps'
    sources and levels, what was missing, and the configuration the level was computed under."""
    r, resolved = result.rating, result.resolved
    config = f"Configuration {configuration['id']} v{configuration['version']}."
    criticality = (
        f"criticality {r.criticality} ({_found(resolved.criticality)})"
        if resolved.criticality is not None
        else "no criticality"
    )
    fallback = result.cvss_fallback
    used = (
        f"CVSS {fallback.version} from {fallback.issuer or fallback.source} rating {fallback.source_key} "
        f"({OWN_VECTOR_NOT_3X}: the vulnerability's own vector is not 3.0 or 3.1); "
        if fallback is not None
        else ""
    )
    if resolved.environmental_metrics is None:
        scores = used + "no Environmental metrics" + (f"; Base {r.base_score} (not used)" if r.base_score is not None else "")
    elif r.unscorable_reason is not None:
        scores = used + f"Environmental metrics ({_found(resolved.environmental_metrics)}) but no scorable vector ({r.unscorable_reason})"
    else:
        scores = used + (
            f"Base {r.base_score}, Environmental {r.environmental_score}, band {r.band}, from {r.environmental_vector} "
            f"({_found(resolved.environmental_metrics)})"
        )
    if r.effect is None:
        return (
            f"Coalfire {r.pain} from the setting {DEFAULT_N_RATING}: missing {', '.join(r.missing)}. "
            f"{criticality}; {scores}. {config}"
        )
    scope = (
        f"agency scope {r.scope} from the setting {UNSTATED_AGENCY_SCOPE} (no stamp)"
        if r.scope_unstated or resolved.agency_scope is None
        else f"agency scope {r.scope} ({_found(resolved.agency_scope)})"
    )
    return f"Coalfire {r.pain}: {criticality}; {scores}; effect {r.effect}; {scope}. {config}"


# --- the batches -----------------------------------------------------------------------------------------------------


def _rows(item: dict[str, Any]) -> int:
    """The rows one evaluation puts in a batch: the node, its EVALUATES edge, its citations and its removals."""
    return 2 + len(item["cites"]) + len(item["removals"]) + len(item["strays"])


def _chunks(changed: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """``changed`` packed in order into batches of at most `CHUNK_ROWS` rows; an evaluation is never split."""
    chunks: list[list[dict[str, Any]]] = []
    rows = 0
    for item in changed:
        size = _rows(item)
        if chunks and rows + size <= CHUNK_ROWS:
            chunks[-1].append(item)
            rows += size
        else:
            chunks.append([item])
            rows = size
    return chunks


def _documents(changed: list[dict[str, Any]], now: datetime.datetime) -> list[dict[str, Any]]:
    """GRIFT documents of one batch each, in order."""
    from tap_grid.grift.upgrade import build_header

    chunks = _chunks(changed)
    documents: list[dict[str, Any]] = []
    for part, chunk in enumerate(chunks, start=1):
        document: dict[str, Any] = {"_reserved": {}, "batches": [_batch(chunk, now.isoformat(), part, len(chunks))]}
        document["metadata"] = build_header(document)
        documents.append(document)
    return documents


def _batch(chunk: list[dict[str, Any]], evaluated_at: str, part: int, parts: int) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    removals: list[dict[str, Any]] = []
    for index, item in enumerate(chunk):
        x, current = item["exposure"], item["current"]
        entity: dict[str, Any] = {
            "entity_type": EVALUATION_TYPE,
            # The name the model derives (`VdrEvaluation.get_name`), which the import checks the envelope against.
            "name": f"VDR {x['finding_source_key']}",
            "dimensions": dict(NODE_DIMENSIONS),
        }
        if current is None:
            # Found or created by its natural key; a first write cannot be made conditional on absence.
            origin = {"from_ref": f"evaluation-{index}"}
            entity["ref"] = origin["from_ref"]
        else:
            # A decision made from what was read carries the version read (`req-tap-cares-action-writes-5`).
            origin = {"from_entity_id": str(current.entity_id)}
            entity["entity_id"] = origin["from_entity_id"]
            entity["entity_expected_version"] = current.entity.version
        nodes.append(
            {
                "entity": entity,
                "node": {**evaluation_key(x, SCHEME), **item["fields"], **_UNSET, "evaluated_at": evaluated_at},
            }
        )
        edges.append(
            {
                "entity": {
                    "ref": f"evaluates-{index}",
                    "entity_type": "edge",
                    "name": EVALUATES_EDGE,
                    "dimensions": dict(NODE_DIMENSIONS),
                },
                "edge": {**origin, "to_entity_id": x["exposure_id"], "edge_type": EVALUATES_EDGE, "properties": {}},
            }
        )
        for n, target in enumerate(item["cites"]):
            edges.append(
                {
                    "entity": {
                        "ref": f"cites-{index}-{n}",
                        "entity_type": "edge",
                        "name": METHOD_INPUT_EDGE,
                        "dimensions": dict(CITE_DIMENSIONS),
                    },
                    "edge": {
                        **origin,
                        "to_entity_id": target,
                        "edge_type": METHOD_INPUT_EDGE,
                        "properties": {"factors": [FACTOR]},
                    },
                }
            )
        removals.extend(
            {
                "edge_type": EVALUATES_EDGE,
                "from": {"entity_id": str(current.entity_id)},
                "to": {"entity_id": target},
                "reason": "a coalfire evaluation judges one exposure, and this is not it",
            }
            for target in item["strays"]
        )
        removals.extend(
            {
                "edge_type": METHOD_INPUT_EDGE,
                "from": {"entity_id": str(current.entity_id)},
                "to": {"entity_id": target.removeprefix("!")},
                "reason": "the coalfire method no longer computes the level from this input",
            }
            for target in item["removals"]
            # An edge this action still cites with other factors is re-sent above, which replaces it.
            if target.removeprefix("!") not in item["cites"]
        )
    part_text = f", part {part} of {parts}" if parts > 1 else ""
    title = f"Coalfire VDR evaluations ({len(chunk)} sent, {len(removals)} citations removed{part_text})"
    batch: dict[str, Any] = {
        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
        "batch_node": {
            "source": BATCH_SOURCE,
            "name": title,
            "description": "The Coalfire method's N-level for each open exposure whose result changed, as a "
            "vdr_evaluation of scheme coalfire with the records the level was computed from, and the removal of "
            "citations that no longer hold. A large run is written in several batches, each its own transaction; an "
            "evaluation and its edges are always in one batch.",
        },
        "nodes": nodes,
        "edges": edges,
    }
    if removals:
        batch["deletes"] = {"on_missing": "warn", "on_tombstoned": "ignore", "nodes": [], "edges": removals}
    return batch
