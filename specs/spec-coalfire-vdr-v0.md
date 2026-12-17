# Coalfire VDR Plugin Specification

**`coalfire_vdr` rates every open vulnerability exposure with the method of Coalfire's whitepaper [*Coalfire's stance on Potential Agency Impact (PAIN) ratings*](https://cdn.coalfire.com/prod/resources/Whitepapers/White-Paper-Coalfire-PAIN-Rating_2026-9-30.pdf) (September 2026): an asset's criticality and the finding's CVSS Environmental score give a customer effect, and the effect with the number of agencies affected gives the PAIN level N1 to N5. It writes that level into `fedramp_20x_vdr` as the evaluation of scheme `coalfire`, and ships the Searches and the panel that show how each level was reached.**

## Plugin Identity

| Row | Value |
| --- | --- |
| Slug | `coalfire_vdr` |
| Display name | `TAP Coalfire VDR` |
| Description | The Coalfire PAIN rating method for FedRAMP VDR: a finding's N-level from its asset's criticality, its CVSS Environmental score and the agencies affected. |
| Kind | Method plugin. It consumes `fedramp_20x_vdr` (the exposures, the finding reach, the evaluation shape, the PAIN levels and the timeframe rows), `computing_core` (the program, host or host group a stamp describes) and `compliance_core` (vulnerability facts), writes its end result into `fedramp_20x_vdr` as the evaluations of scheme `coalfire`, and is consumed by the pages and products that show vulnerability posture. |

Default dimensions, one key for every node and edge the plugin ships:

| Key | Value | Why |
| --- | --- | --- |
| `fedramp.rule` | `vdr` | The same rule-family key as `fedramp_20x_vdr`, so one filter scopes to VDR. The value is not the entity type. |

## Philosophy

FedRAMP publishes the PAIN levels and the table from a customer effect and an agency scope to a level (VER-EVA-EPA). It does not say how a provider decides the effect. The whitepaper supplies one way: classify each asset's criticality once, compute the CVSS Environmental score for the finding on that asset, and read the effect from a published calibration table. The paper's argument is that the two inputs measure different things, so both are needed, and that neither may be replaced by a guess.

**Self-contained.** Everything the method needs to know about an asset is the method's own record in this plugin: the criticality, the CVSS Environmental metrics and the agency scope. `fedramp_20x_vdr` is not changed for this plugin. `stackarmor_vdr` keeps its own record of an asset's security requirements, and nothing here reads it. A type moves to the base when a second method needs it, not before (ruled by the owner, 2026-12-11).

**Stamps, not fields.** Each of the three inputs is a node of its own that points at the asset it describes, so installing the method changes no node or edge that describes the system. Criticality and the Environmental metrics are two stamps with two rationales, because the paper requires that criticality rest on a basis that does not restate the confidentiality, integrity and availability requirements. Kept apart, a reviewer can read both rationales and see whether one fact was counted twice. The plugin does not check that itself.

**The end result lands in the base's shape.** The plugin writes one `vdr_evaluation` of scheme `coalfire` per open exposure, as the base's method contract requires (`req-fedramp-20x-vdr-method`), so deadlines, incident Searches, report documents and any comparison with another method read one shape. Its house format (the stamps, the tables, the score and every intermediate) stays here.

**The tables and the fallback are the provider's to set.** The calibration is the provider's published choice, and the paper expects providers to adjust and publish theirs, so its rows can be changed by whoever the instance lets write them; the grid keeps the history, and every evaluation cites the rows it read. The plugin validates each row's values and does not hold a second copy to compare against. The same holds for the configured fallback level: any of N1 to N5 is accepted, because the choice and its record are the operator's.

**No built-in fallback rating.** The paper assigns N3 when an asset is unclassified or the Environmental score was not computed. N3 is the level for an effect on one agency, and a multi-tenant offering is rarely in that case, so this plugin has no fallback of its own: the level used when an input is missing is a required setting of the run configuration, chosen by the operator and recorded on every evaluation that used it (ruled by the owner, 2026-12-11).

Three states. An input the plugin does not hold is reported as missing, with the configured level and the name of what was missing, and never as the favourable answer. A CVSS vector the plugin cannot score is treated as a missing Environmental score, not as a low one.

What the plugin deliberately does not do: it does not decide which exposures exist or who owns them (the base's reach and exposure collector do); it does not determine whether a vulnerability is likely exploitable or internet reachable, for which the paper gives no rule; it does not classify assets, which is a person's judgment recorded as a stamp; and it does not read or write another method's records.

**Provenance markers.** *Documented:* the whitepaper, read in full on 2026-11-22 (its two tables, its default, its four worked examples and its documentation standard); FIRST's CVSS v3.1 specification, section 7.3, for the Environmental equations the paper cites and does not restate; `fedramp_20x_vdr` v0.5.6 and v0.5.7 and `stackarmor_vdr` v0.9.4 and v0.9.5, read on 2026-12-11. *Observed:* a scratch implementation of the v3.1 Environmental equations returned 9.8, 8.0 and 2.7 for the three vectors of `req-coalfire-vdr-examples-3`, the three scores the paper prints for its Example C (run 2026-11-22). *Designed:* everything under Requirements. The paper prints no CVSS vector for any example, so the vectors in the examples are this plugin's choice of inputs that reproduce the paper's scores and bands.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | The Paper's Result | An exposure with the paper's inputs gets the paper's effect and N-level, and a reviewer can redo it by hand from the row. |
| 2 | Nothing Assumed Silently | A missing input is named on the result, and the level it gets is one an operator set. |
| 3 | Comparable | The end result is the base's evaluation shape, so the method sits beside any other. |
| 4 | Self-Contained | The plugin holds every record the method reads about an asset, and changes no other plugin. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | :---: | --- |
| req-coalfire-vdr-criticality | [Criticality Stamp](#criticality-stamp) | Implemented | The `coalfire_criticality` node: Low, Moderate or High for an asset, with its basis. |
| req-coalfire-vdr-environmental-metrics | [Environmental Metrics Stamp](#environmental-metrics-stamp) | Implemented | The `environmental_metrics` node: an asset's CVSS Environmental metrics as a vector fragment, with its rationale. |
| req-coalfire-vdr-agency-scope | [Agency Scope Stamp](#agency-scope-stamp) | Implemented | The `agency_scope` node: whether one agency or more than one is affected through an asset. |
| req-coalfire-vdr-resolution | [Stamp Resolution](#stamp-resolution) | Implemented | The three edges from a stamp to a program, host or host group, and which stamp decides an exposure. |
| req-coalfire-vdr-calibration | [Calibration Table](#calibration-table) | Implemented | The paper's Figure 3 as twelve seeded rows: criticality and severity band to customer effect. |
| req-coalfire-vdr-effect-levels | [Effect Level Table](#effect-level-table) | Implemented | FedRAMP's table as four seeded rows: customer effect and agency scope to N-level. |
| req-coalfire-vdr-score | [Environmental Score](#environmental-score) | Implemented | The CVSS 3.0 and 3.1 Environmental score and its severity band, as a pure function. |
| req-coalfire-vdr-cvss-fallback | [CVSS 3.x Fallback](#cvss-3x-fallback) | Implemented | When a vulnerability's own vector is not CVSS 3.0 or 3.1, the first configured rating issuer's CVSS 3.x rating of the same CVE is scored instead, and the evaluation records which and why. George, Q209a. |
| req-coalfire-vdr-rating | [The Rating](#the-rating) | Implemented | The pure function from the resolved inputs and the tables to the effect and N-level, or to the configured level with the missing input named. |
| req-coalfire-vdr-eval | [Evaluation Action](#evaluation-action) | Implemented | The `coalfire_eval` CARES action: the method's result for every open exposure as a `vdr_evaluation` of scheme `coalfire`, and its run configuration. |
| req-coalfire-vdr-search | [The Searches](#the-searches) | Implemented | The `coalfire-pain`, `coalfire-assets` and `coalfire-summary` `module` Search runners. |
| req-coalfire-vdr-finding | [Exposure Walk-Through](#exposure-walk-through) | Implemented | The `coalfire-finding` `module` Search runner: one exposure as a breakdown and as the ordered steps of its rating. |
| req-coalfire-vdr-panel-finding | [The Finding Panel](#the-finding-panel) | Implemented | The `coalfire_finding` panel type that shows the breakdown and the steps. |
| req-coalfire-vdr-examples | [The Paper's Examples](#the-papers-examples) | Implemented | The paper's four worked examples as tests of the rating. |
| req-coalfire-vdr-pages | [Opt-In Pages Bundle](#opt-in-pages-bundle) | Implemented | The plugin's own Search records and a minimal finding page, as the GRIFT bundle `pages`, seeded only by a boot record that names it. George, Q209b. |
| req-coalfire-vdr-nongoals | [v0 Non-Goals](#v0-non-goals) | Implemented | What this version does not build. |
| req-coalfire-vdr-cvss4 | [CVSS 4.0](#v0-non-goals) | Backlog | Scoring a CVSS 4.0 vector; the paper cites v3.1 only. |
| req-coalfire-vdr-reduction | [Reduction History](#v0-non-goals) | Backlog | The paper's documentation fields for a rating's reduction history and next planned reduction. |
| req-coalfire-vdr-exploitability | [LEV And IRV](#v0-non-goals) | Backlog | Setting likely exploitable or internet reachable; waits on a rule from Coalfire. |
| req-coalfire-vdr-preclassify | [Classification Gate](#v0-non-goals) | Backlog | Reporting or refusing assets that carry findings and no criticality. |

### Criticality Stamp
----
RID: `req-coalfire-vdr-criticality`

Status: `Implemented`

The paper's first input is how much the provider's customers depend on an asset: Low, Moderate or High. It is a person's judgment about the asset, made once and revisited, so it is a stamp. It carries the name `coalfire_criticality` because the scale and its meaning are this method's; another method's criticality would be another type.

#### Implementation

Model `tap_plugin/coalfire_vdr/models/coalfire_criticality.py`, entity type `coalfire_vdr__coalfire_criticality`, `NATURAL_KEY = ("source", "stamp_key")`.

| Field | Meaning |
| --- | --- |
| `source` | Required. Who made the stamp (a person, a seed, a collector). |
| `stamp_key` | Required. The source's own name for the stamp, unique within the source. |
| `level` | Required: `low`, `moderate` or `high`. |
| `basis` | Required, non-empty text. What the level rests on: mission dependency, customer-facing status or federal data tier, in the assigner's words. |
| `assigned_by` | Who assigned the level, or `null` when not recorded. |
| `assigned_at` | When, or `null` when not recorded. |

Display name: the level, then ` criticality: `, then `stamp_key`, cut to the name column.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-criticality-1 | Keyed By Source | Implemented | Two writes with one `source` and `stamp_key` are one node; the same `stamp_key` from two sources is two nodes. | |
| req-coalfire-vdr-criticality-2 | Level From Three | Implemented | A `level` outside `low`, `moderate`, `high` is refused. | |
| req-coalfire-vdr-criticality-3 | Basis Required | Implemented | A stamp with an empty or absent `basis` is refused. | The paper requires a stated basis; whether it overlaps the security requirements is for a reviewer. |

### Environmental Metrics Stamp
----
RID: `req-coalfire-vdr-environmental-metrics`

Status: `Implemented`

The paper's second input is the CVSS Environmental score, which needs what the deploying organization knows about the asset: its confidentiality, integrity and availability requirements, and any Base metric that is different on this asset (reachable only locally, for example). CVSS writes those as metrics in a vector, so the stamp stores them that way and the score is computed from the finding's vector with the asset's fragment appended.

#### Implementation

Model `tap_plugin/coalfire_vdr/models/environmental_metrics.py`, entity type `coalfire_vdr__environmental_metrics`, `NATURAL_KEY = ("source", "stamp_key")`.

| Field | Meaning |
| --- | --- |
| `source`, `stamp_key` | As on the criticality stamp. Required. |
| `metrics` | Required. A CVSS 3.x Environmental fragment: one or more of `CR`, `IR`, `AR`, `MAV`, `MAC`, `MPR`, `MUI`, `MS`, `MC`, `MI`, `MA`, each once, written `KEY:VALUE` and joined by `/`, with the values the CVSS v3.1 specification allows for that metric. No prefix and no Base metric. |
| `rationale` | Required, non-empty text. Why these values hold for this asset. |

A fragment that sets no metric cannot be written: with nothing set, the Environmental score equals the Base score, which the paper names as an error. Display name: `Environmental metrics: `, then `stamp_key`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-environmental-metrics-1 | Fragment Validated | Implemented | A `metrics` value with an unknown key, a repeated key, a Base metric, a value the specification does not allow for its key, or no metric at all is refused. | |
| req-coalfire-vdr-environmental-metrics-2 | Rationale Required | Implemented | A stamp with an empty or absent `rationale` is refused. | |
| req-coalfire-vdr-environmental-metrics-3 | Keyed By Source | Implemented | As `req-coalfire-vdr-criticality-1`. | |

### Agency Scope Stamp
----
RID: `req-coalfire-vdr-agency-scope`

Status: `Implemented`

FedRAMP's table needs to know whether an effect reaches one agency or more than one. The plugin records that per asset, as a stamp, because the grid holds no record of which agencies use which part of an offering.

#### Implementation

Model `tap_plugin/coalfire_vdr/models/agency_scope.py`, entity type `coalfire_vdr__agency_scope`, `NATURAL_KEY = ("source", "stamp_key")`.

| Field | Meaning |
| --- | --- |
| `source`, `stamp_key` | As on the criticality stamp. Required. |
| `scope` | Required: `one` or `more_than_one`. |
| `rationale` | Required, non-empty text. |

An asset with no such stamp has an unstated scope (`req-coalfire-vdr-rating`); there is no `unstated` value to write.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-agency-scope-1 | Scope From Two | Implemented | A `scope` outside `one` and `more_than_one` is refused, and so is an empty `rationale`. | |
| req-coalfire-vdr-agency-scope-2 | Keyed By Source | Implemented | As `req-coalfire-vdr-criticality-1`. | |

### Stamp Resolution
----
RID: `req-coalfire-vdr-resolution`

Status: `Implemented`

A stamp describes a program, a host or a host group. An exposure can have a stamped program, sit on a stamped host and belong to stamped groups at once, so one rule decides which stamp is read. It is the order `stackarmor_vdr` uses (ruled by the owner for that plugin, 2026-12-10), written here because this plugin is self-contained. A program is the code that carries the finding, so a stamp on it is the most direct statement about the exposure; a host or a group stamp speaks for everything on it and is read only when the program has none. The order can lower a result: a program stamped Low on a host stamped High resolves to Low. That is intended, and the row names the level the deciding stamp was found at so a reviewer sees it.

#### Implementation

Three edge types, each with all three stamp types as sources and the plain identity:

| Edge | Target |
| --- | --- |
| `STAMPS_PROGRAM__coalfire_vdr` | `computing_core__program` |
| `STAMPS_HOST__coalfire_vdr` | `computing_core__host` |
| `STAMPS_HOST_GROUP__coalfire_vdr` | `computing_core__host_group` |

`tap_plugin/coalfire_vdr/resolution.py` resolves each of the three inputs separately for a reach row of the base (`reach_rows`), taking the first level that holds a stamp of that kind:

1. **Program.** A program involved in the row (its owner, or a program its container runs).
2. **Host.** The row's host.
3. **Group.** A host group the host is a member of (`MEMBER_OF_HOST_GROUP`).
4. **None.** The input is missing.

When one level holds several stamps of a kind, the one that rates higher decides: the higher criticality, `more_than_one` over `one`, and for Environmental metrics the fragment that gives the higher Environmental score for this finding. A lower level never raises or lowers a higher one. The function returns, per input, the deciding stamp's id and the level it was found at.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-resolution-1 | Program, Then Host, Then Group | Implemented | With a stamp of one kind on the row's program, host and group, the program's decides; without the program's, the host's; without both, the group's. A program stamped `low` on a host stamped `high` resolves to `low`, found at `program`. | The lowering case is a test. |
| req-coalfire-vdr-resolution-2 | Inputs Resolve Apart | Implemented | A criticality on the program and Environmental metrics on the host both apply to one row. | |
| req-coalfire-vdr-resolution-3 | Stricter Within A Level | Implemented | Two stamps of one kind at one level resolve to the higher-rating one, by the three rules above. | |
| req-coalfire-vdr-resolution-4 | Missing Is Returned | Implemented | A row with no stamp of a kind at any level returns that input as missing, not as a default value. | |
| req-coalfire-vdr-resolution-5 | Edge Ends | Implemented | Each edge names the three stamp types as its only sources and one target type, and refuses a source that is not a stamp. Resolution reads an edge type only at its own target type, so a stamp edge that reaches another type decides nothing. | The grid refuses a wrong target where the target type declares the edges it receives (a host, a host group). computing_core's program declares none, so core admits a `STAMPS_HOST` edge to a program: an edge's `targets` list is not enforced against such a type (core's permission union, read in `tap_grid/constraints.py` at tap 0.7.1). Found while testing; reported to the core owner. |

### Calibration Table
----
RID: `req-coalfire-vdr-calibration`

Status: `Implemented`

The paper's Figure 3 turns a criticality and a severity band into a customer effect. The paper asks providers to publish their calibration, so the table is data on the grid that a provider can read and change, with history, and the method reads it from there.

#### Implementation

Model `tap_plugin/coalfire_vdr/models/calibration_cell.py`, entity type `coalfire_vdr__calibration_cell`, `NATURAL_KEY = ("criticality", "severity_band")`, with the field `effect` (`minimal`, `narrow`, `disruptive` or `debilitating`). `grift/calibration.grift.json` seeds the paper's twelve cells:

| Criticality | Low (0.1–3.9) | Medium (4.0–6.9) | High (7.0–8.9) | Critical (9.0–10.0) |
| --- | --- | --- | --- | --- |
| High | Narrow | Disruptive | Disruptive | Debilitating |
| Moderate | Minimal | Narrow | Disruptive | Disruptive |
| Low | Minimal | Minimal | Narrow | Narrow |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-calibration-1 | Twelve Cells | Implemented | The bundle holds exactly the twelve cells above. | Compared with the paper's Figure 3. |
| req-coalfire-vdr-calibration-2 | Values Closed | Implemented | A cell with a criticality, band or effect outside the lists is refused. | |
| req-coalfire-vdr-calibration-3 | Read From The Grid | Implemented | The rating reads the cells from the grid; no cell value is a constant in code. Both tables are checked whole before anything is rated: a missing cell or effect row fails the run and is named, whether or not an exposure would have needed it, and a Search refuses with the same message. | |

### Effect Level Table
----
RID: `req-coalfire-vdr-effect-levels`

Status: `Implemented`

FedRAMP's rule VER-EVA-EPA gives the N-level for a customer effect and an agency scope. The paper reproduces it as Figure 2. It is rule text and not Coalfire's choice, and it is here only because this plugin is self-contained.

#### Implementation

Model `tap_plugin/coalfire_vdr/models/effect_level.py`, entity type `coalfire_vdr__effect_level`, `NATURAL_KEY = ("effect",)`, with the fields `level_one_agency` and `level_more_than_one` (each one of the base's levels `N1` to `N5`). `grift/effect-levels.grift.json` seeds four rows:

| Effect | One agency | More than one |
| --- | --- | --- |
| Minimal | N1 | N1 |
| Narrow | N2 | N2 |
| Disruptive | N3 | N4 |
| Debilitating | N4 | N5 |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-effect-levels-1 | Four Rows | Implemented | The bundle holds exactly the four rows above. | Compared with the paper's Figure 2. |
| req-coalfire-vdr-effect-levels-2 | Levels Are The Base's | Implemented | A row whose level is not one of the base's `LEVELS` is refused. | |

### Environmental Score
----
RID: `req-coalfire-vdr-score`

Status: `Implemented`

The Environmental score is the published CVSS arithmetic, not Coalfire's. The paper says to use it and never the Base score.

#### Implementation

`tap_plugin/coalfire_vdr/cvss.py`, pure Python with no Django import. `environmental_score(vector, version, fragment)` takes a finding's CVSS 3.0 or 3.1 vector and a stamp's fragment and returns the Base score, the Environmental score, the full Environmental vector and the severity band, and `parse_fragment` reads and validates a stamp's fragment for the model of `req-coalfire-vdr-environmental-metrics`. The function returns (`low` 0.1–3.9, `medium` 4.0–6.9, `high` 7.0–8.9, `critical` 9.0–10.0), by the equations of section 7.3 of the specification for that version, including its Roundup. Only the stamp's fragment supplies Environmental metrics: a metric it does not set takes the vector's Base value, and an unset requirement is Medium, as the specification says. Environmental metrics in the finding's own vector are validated and ignored, so a scanner's vector cannot move an asset's score. It raises `Unscorable`, with a reason, for an absent vector, a version other than 3.0 or 3.1, or a vector that does not parse. An Environmental score of 0.0 is below the paper's lowest band; it is returned with the band `low`, a local choice that Coalfire has been asked about.

The module is marked for a later move to `compliance_core`, which owns the vulnerability record and has no CVSS arithmetic today.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-score-1 | The Specification's Examples | Implemented | The Base score the function returns equals the published score for a set of v3.1 vectors that covers scope changed and unchanged and every Base metric value; with every requirement Medium and nothing modified, the unchanged-scope Environmental score equals it; and the paper's Example C scores (9.8, 8.0, 2.7) are reproduced. | Seven vectors and scores are from FIRST's v3.1 examples document, three more complete the metric values. FIRST publishes no Environmental example scores, so the Environmental path is held by the identity and by the paper's numbers. |
| req-coalfire-vdr-score-6 | Version 3.0 On Its Own Equations | Implemented | For v3.0 vectors the function uses the v3.0 specification's equations where they differ from v3.1: the changed-scope modified impact and Roundup. A test works the expected score from each specification's printed equation, outside the module, for a changed-scope vector at Medium and at Low requirements, and shows the two Roundups differ on 4.000002. | The two differences are read from the two specifications. No published v3.0 Environmental score exists to compare with. Raised in review of PR# 5. |
| req-coalfire-vdr-score-2 | Unset Takes Base | Implemented | With a fragment setting only `CR`, every modified metric equals its Base metric; and an Environmental metric carried in the finding's vector changes neither the score nor the returned vector, whether or not the fragment sets that metric. | The second half was raised in review of PR# 7. |
| req-coalfire-vdr-score-3 | Unscorable Is Raised | Implemented | An absent vector, a 4.0 vector and a malformed vector each raise `Unscorable` and return no score. | |
| req-coalfire-vdr-score-4 | Bands | Implemented | 0.0 and 3.9 are `low`, 4.0 and 6.9 `medium`, 7.0 and 8.9 `high`, 9.0 and 10.0 `critical`. | The 0.0 case is the local choice above. |
| req-coalfire-vdr-score-5 | No Django | Implemented | The module imports nothing from Django or the grid. | |

### CVSS 3.x Fallback
----
RID: `req-coalfire-vdr-cvss-fallback`

Status: `Implemented`

The method scores a CVSS 3.0 or 3.1 vector only (`req-coalfire-vdr-score`). In the field, most unscorable exposures had a vulnerability whose primary vector was CVSS 4.0 (### exposures) or 2.0 (###), while another issuer's CVSS 3.1 rating of the same CVE was on the grid for nearly every one. George, Q209 ("yes to all"), 2026-12-17: when the exposure's own vector is not 3.0 or 3.1, use the highest-ranked CVSS 3.x rating on the grid for that CVE, record which rating was used and why, and keep `unsupported_version` when there is none. The ranking is declared here, not inferred from another plugin's configuration (atc2's call under "explicit over silent", Q85c).

#### Implementation

**The setting.** `cvss_fallback_sources`, required in the `coalfire_eval` run configuration, with no default: an ordered list of unique rating issuers, each `CSAF:<namespace>` or `CNA:<orgId>`, for example `["CSAF:https://alas.aws.amazon.com"]`. `[]` uses none. Any other entry is refused at save and by the Searches. A source names the issuer's container the way compliance_core's `compliance_vulnerability_rating` node, written by vuln_mosaic, keys it: `CSAF:<namespace>` matches the `source_key` `csaf:<namespace>:<CVE>`, and `CNA:<orgId>` matches `cna:<orgId>:<CVE>`, with any `#<scale>`.

**When it applies.** Only when the vulnerability has a vector of its own and that vector declares a version other than 3.0 or 3.1 (its `CVSS:` prefix, else the record's `cvss_version`), the case the method calls `unsupported_version`. A vulnerability with no vector at all stays `no_vector`.

**Which rating.** The current ratings (`state` `current`) with a `RATES_COMPLIANCE_VULNERABILITY` edge to the vulnerability, a `cvss_version` of `3.1` or `3.0` and a vector that declares that same version (a rating whose vector declares another version is skipped, never scored under the wrong one). The first source in the list that has one is used, 3.1 before 3.0 within a source, then the lowest `source_key`. Its vector and version are scored exactly as an own vector would be. With none, the exposure stays `unsupported_version` and takes `default_n_rating`, as before.

**What is recorded.** On the evaluation, the rationale names the CVSS version, the issuer, the rating's `source_key` and the reason `own_vector_not_3x`, and a `CITES_INPUT` edge for `pain` goes to the rating node beside the vulnerability. On the `coalfire-pain` row, `cvss_fallback` is `{rating_id, source_key, issuer, version, vector, source, reason}`, or null. The walk-through's first step says the rating was scored instead, and why.

**Upgrade.** The setting raises `CONFIG_SCHEMA_VERSION` to 2. The 1->2 step refuses with the setting named: a version 1 configuration is invalid (a run is `misconfigured`, the editor shows it invalid) until an operator declares the list and saves it at version 2. **The field configuration must add the setting on upgrade.** With `[]`, it rates exactly as before.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-cvss-fallback-1 | The First Listed 3.x Rating | Implemented | A vulnerability whose own vector is 4.0, or 2.0, with a current 3.1 rating from the first listed source, is rated from that rating's vector: the level, the rationale naming the version, issuer, `source_key` and `own_vector_not_3x`, a citation of the rating, and the `coalfire-pain` row's `cvss_fallback`. The list's order decides between sources, and 3.1 beats 3.0 within one. | George, Q209a, 2026-12-17. |
| req-coalfire-vdr-cvss-fallback-2 | None Applies, Nothing Changes | Implemented | With `[]`, with only a withdrawn rating, a rating from an unlisted source, or a rating of another CVE, the exposure stays `unsupported_version` with `default_n_rating`. An own 3.0 or 3.1 vector is never replaced. | |
| req-coalfire-vdr-cvss-fallback-3 | Required, No Default | Implemented | `cvss_fallback_sources` is required with no default; a missing, malformed or repeated entry is refused; the 1->2 migration step refuses, naming it. | Explicit over silent (Q85c). |

### The Rating
----
RID: `req-coalfire-vdr-rating`

Status: `Implemented`

One function holds the method, so the action and every Search give the same answer for the same inputs.

#### Implementation

`tap_plugin/coalfire_vdr/rating.py`, pure. `rate(...)` takes the resolved criticality, the result of the Environmental score or its `Unscorable` reason, the resolved agency scope, the two tables and the run configuration's settings, and returns a record with every intermediate: criticality, Base and Environmental score, vector, band, effect, scope, N-level, and what was missing.

1. If the criticality is missing, or the Environmental score could not be computed (no Environmental metrics stamp, or `Unscorable`), the N-level is the configured `default_n_rating` and the record lists each missing input by name: `criticality`, `environmental_metrics`, `cvss_vector`. No effect is returned; an Environmental score that was computed is still returned, so a row shows it.
2. Otherwise the effect is the calibration cell for the criticality and the band, and the N-level is the effect row's level for the agency scope.
3. When the agency scope is unstated, the record says so and the scope used comes from the run configuration (`req-coalfire-vdr-eval-9`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-rating-1 | The Two Tables | Implemented | For every criticality, band and scope the N-level is the one the two tables give. | The twenty-four combinations, against the tables as the tests state them (`tests/paper_tables.py`); the seed bundles are tested equal to those, and the action reads the tables from the grid. |
| req-coalfire-vdr-rating-2 | Missing Uses The Setting | Implemented | With the criticality missing, the Environmental metrics missing or the vector unscorable, the N-level equals `default_n_rating` for each value of that setting, and the record names every missing input. | |
| req-coalfire-vdr-rating-3 | No Built-In Level | Implemented | The module chooses no N-level of its own: every level it returns comes from the setting or the effect table, the only level literals in it are the list a setting is checked against, and `rate` called with a configuration that lacks `default_n_rating` or `unstated_agency_scope` raises, for every exposure and not only one that needs the setting. | Ruled by the owner, 2026-12-11. |
| req-coalfire-vdr-rating-4 | Base Score Never Rates | Implemented | With no Environmental metrics stamp, the Base score appears in the record and is not used to pick an effect. | The paper's first pitfall. |
| req-coalfire-vdr-rating-5 | Pure | Implemented | The module imports nothing from Django or the grid. | |

### Evaluation Action
----
RID: `req-coalfire-vdr-eval`

Status: `Implemented`

The method's result has to be where every other method's is. The step that computes it reads the grid, applies the method and writes the result back, which is an action (`req-tap-cares-action-shape`); the owner ruled it an action and not a collector on 2026-12-11.

#### Implementation

`tap_plugin/coalfire_vdr/actions/coalfire_eval.py` holds `CoalfireEvalAction`, registered at `ready()` with `register_action("coalfire_eval", CoalfireEvalAction, scope="coalfire_vdr", ...)`. `ready()` also calls the base's `register_method(scheme="coalfire", evaluator="coalfire_vdr", collector=("coalfire_vdr", "coalfire_eval"), documented_defaults=...)`; the base stores that pair as the scheme's writer and does not look it up among collectors (read in `fedramp_20x_vdr` v0.5.6, `methods.py`).

**Declarations.** `SECRETS = NO_SECRETS`; `SELF_TEST = NO_SELF_TEST`; `OVERLAP_WITHIN_CONFIGURATION = False`; it makes no outbound call and writes no file. `CONFIG_SCHEMA` (version 2, `additionalProperties: false`) has exactly three required settings, those of `-8` and `-9` and `cvss_fallback_sources` (`req-coalfire-vdr-cvss-fallback`; version 1 had the first two, and its 1->2 step refuses until the third is declared), and the documented defaults registered with the base are their two names, `default_n_rating` and `unstated_agency_scope`. `OVERLAP_ACROSS_CONFIGURATIONS = False` (`-10`). `DEADLINE` is 30 minutes, measured and approved (`-11`). A run writes in batches of at most 2,000 rows (`CHUNK_ROWS`), each its own transaction, an evaluation and its edges always together: core holds a lock per natural key until a batch commits, and the bound is the one the owner ruled for another plugin's chunked write (2026-11-23) and `stackarmor_vdr` uses. An update of an existing evaluation carries the version read. `tap_plugin/coalfire_vdr/method.py` holds the computation the action and the Searches share.

**One run.** It declares one scope, reads the open exposures (`open_exposure_rows`), the vulnerability facts of their findings, the stamps and the two tables, and rates each exposure with `rate`. For each open exposure it writes one `vdr_evaluation` under the exposure's key and scheme `coalfire`, with the dimension `vdr.scheme: coalfire` on the node and its `EVALUATES_EXPOSURE` edge:

| Field | Value |
| --- | --- |
| `pain` | The N-level. |
| `likely_exploitable`, `internet_reachable` | Not on the evaluation since `fedramp_20x_vdr` 0.6.0: a method sets PAIN only, and the two flags are the base's analysis records (George, Q202c). The method never had a rule for either. |
| `evaluator` | `coalfire_vdr`. |
| `evaluated_at` | The run's time. |
| `rationale` | One short paragraph with every intermediate of the record, the stamps' sources and levels, and what was missing. |
| `method_defaults` | For `pain`, the name of each documented default the value rests on; absent when none. |
| `run_configuration_id`, `run_configuration_version` | The configuration the run used. |

It draws one `CITES_INPUT` edge with `factors: ["pain"]` to each record the level was computed from: the deciding criticality, Environmental metrics and agency scope stamps, the vulnerability, the calibration cell and the effect row. The evaluation is a persistent node; it is re-sent only when a field or a cited input differs from what the grid holds, so a second run over an unchanged grid writes nothing. Evaluations of closed exposures are left as they are.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-eval-1 | One Per Open Exposure | Implemented | After one run every open exposure has exactly one evaluation of scheme `coalfire` with `EVALUATES_EXPOSURE`, `evaluator` and `evaluated_at`, and a run writes no evaluation for an exposure that is closed. An evaluation written while its exposure was open stays as it was when the exposure closes; the base's Searches read open exposures only. | |
| req-coalfire-vdr-eval-2 | The Level Counts | Implemented | The base's `backed_factors(..., scheme="coalfire")` returns the written `pain` for a rated exposure and for one that used the configured level. | A rated level is backed by `CITES_INPUT`, a configured one by `method_defaults`. |
| req-coalfire-vdr-eval-3 | Inputs Cited | Implemented | A rated evaluation has a `CITES_INPUT` edge to each of the six records above and to nothing else; one that used the configured level cites only the inputs it did have: the deciding criticality and Environmental metrics stamps and the vulnerability, where they exist. | An agency scope stamp is cited only when there is an effect for it to pick a level for. |
| req-coalfire-vdr-eval-4 | Other Factors Null | Retired | No evaluation of scheme `coalfire` has `likely_exploitable` or `internet_reachable` set. | Retired with `fedramp_20x_vdr` 0.6.0, which removes both columns from the evaluation (Q200, Q202c): nothing is left to keep null. |
| req-coalfire-vdr-eval-5 | Safe To Run Again | Implemented | A second run over an unchanged grid submits no batch; changing one stamp re-sends only the evaluations it decides. | |
| req-coalfire-vdr-eval-6 | Other Schemes Untouched | Implemented | A run reads and writes no evaluation of another scheme. | |
| req-coalfire-vdr-eval-7 | Registered Once | Implemented | The scheme `coalfire` is registered once, to the action, and the base's `vdr-method-inputs-check` reports nothing for the action's output. | `accepts_evidence` was dropped with `fedramp_20x_vdr` 0.6.0 (Q198, Q201d), whose `register_method` no longer takes it. |
| req-coalfire-vdr-eval-8 | The Default Level Is A Required Setting | Implemented | `CONFIG_SCHEMA` requires `default_n_rating`, one of `N1` to `N5`, with no schema default; a configuration without it is refused at save, and the value is recorded on every evaluation that used it. | Ruled by the owner, 2026-12-11: one setting covers any missing input, and the evaluation records which input was missing. |
| req-coalfire-vdr-eval-9 | Unstated Agency Scope Is A Required Setting | Implemented | `CONFIG_SCHEMA` requires `unstated_agency_scope`, `one` or `more_than_one`, with no schema default; it is the scope used when an asset has no agency scope stamp, and an evaluation that used it names it in `method_defaults`. | Ruled by the owner, 2026-12-11: nothing is hard-coded. A built-in "one agency" would understate a multi-tenant offering. |
| req-coalfire-vdr-eval-10 | Several Configurations: The Last Run Wins | Implemented | An instance may hold any number of `coalfire_eval` configurations, and no run refuses because another exists. `OVERLAP_ACROSS_CONFIGURATIONS = False`, so two runs never interleave. An exposure has one evaluation of scheme `coalfire`, so a run under another configuration re-sends every evaluation its settings change, and the last run's configuration is the one deadlines and reports read. Each evaluation records the configuration and version that wrote it. | Ruled by the owner, 2026-12-11 ("last run wins"); the pattern `stackarmor_vdr` uses. The page shows when a stored level is not the one its configuration computes (`req-coalfire-vdr-search-7`). Raised in review of PR# 5. |
| req-coalfire-vdr-eval-11 | Measured Deadline | Implemented | `DEADLINE` is 30 minutes, set from runs measured at more than one data size and approved by the owner: 2.8 times the slowest measured run. | Measured 2026-12-11 in one session stack (12 cores, 20 GB, tap main at 62c37c6b, one finding a host, stamps on hosts and host groups). A first run, which writes every evaluation: 29 s at 1,000 open exposures, 122 s at 5,000, 573 s at 20,000, about 29 ms an exposure. A run that re-sends every evaluation after a configuration change, at 20,000: 648 s in 58 batches. A run with nothing to change, at 20,000: 24 s. The time grows in step with the number of exposures. Approved by the owner on 2026-12-11 ("61: 30 minutes"), who noted that the right value depends on the size of the environment; a deadline derived from the size of the grid is backlogged in core as Issue# 1891 - tap. |

### The Searches
----
RID: `req-coalfire-vdr-search`

Status: `Implemented`

A page shows the method's rows with every intermediate, computed when the page loads, so a reader sees how each level was reached and not only the stored level.

#### Implementation

Three `module` Search runners in `tap_plugin/coalfire_vdr/searches/pain.py`, registered in the manifest. They read through `tap_grid.gryphon.read_scope` with the caller's `db_alias`, share one computation with the action (`resolution`, `cvss`, `rating`), and store nothing. Each takes `configuration_id`, required: the `coalfire_eval` run configuration whose settings it rates with, so a page never shows a level the action would not write. `coalfire-pain` also takes `fedramp_class`, required, with no default (the paper assumes Class C; the instance's Search node says so).

| Runner | Returns |
| --- | --- |
| `coalfire-pain` | One row per open exposure: finding, vulnerability, component, owner, host and container; the record of `rate`; the stored evaluation's `pain` and `evaluated_at` for scheme `coalfire`, or null when none exists, and `stored_differs`, true when the stored level is not the level just computed; each deciding stamp's source and the level it was found at; the deadline hours for the class and the level, from the base's `deadline_hours`. Optional `entity_id` limits it to one finding, and optional `finding_source` to the exposures whose finding has that source (`coalfire-summary` takes it too, so a count matches the rows). The method sets neither likely exploitable nor internet reachable, so the deadline is read in the base's worst column and the row names it (`exposure_column`). Optional `max_results` bounds the rows returned and the envelope says how many were left out; with none, every row is returned. |
| `coalfire-assets` | One row per stamped program, host or host group: its criticality and basis, its Environmental metrics and rationale, its agency scope, and which are missing. |
| `coalfire-summary` | Counts of the `coalfire-pain` rows, by the required input `view`: `by_pain` (each N-level), `by_effect` (each effect, and `none` for rows rated with the configured level) or `by_missing` (each combination of missing inputs that occurs, and `none`). Each row is `key`, `rows` and `percent`. |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-search-1 | Same Answer As The Action | Implemented | Straight after a run, for every open exposure, the `pain` of the `coalfire-pain` row equals the `pain` the action wrote under the same configuration, and `stored_differs` is false. | |
| req-coalfire-vdr-search-7 | A Stale Result Is Flagged | Implemented | After a deciding stamp, a table row or the configuration changes and before the action runs again, the row shows the newly computed level, the stored level and `stored_differs` true, whether or not the level came out the same; an exposure with no stored evaluation shows null and true. `stored_differs` is true when any field the action writes (the level, the rationale, the documented defaults, the configuration and its version) is not what it would write now; the row also carries the stored evaluation's configuration and version. | The Searches compute on read and the stored evaluation is what deadlines and reports use, so a row never shows one without the other. Raised in review of PR# 5. |
| req-coalfire-vdr-search-2 | Both Scores Shown | Implemented | Every row carries the Base score and, when computed, the Environmental score and its vector. | |
| req-coalfire-vdr-search-3 | Missing Is Named | Implemented | A row rated with the configured level names each missing input and the level's setting. | |
| req-coalfire-vdr-search-4 | Required Inputs | Implemented | A run without `configuration_id`, or `coalfire-pain` without `fedramp_class`, is refused with the input named. | |
| req-coalfire-vdr-search-8 | Class In Either Case | Implemented | `fedramp_class` given as `A` to `D` is read as `a` to `d` by `coalfire-pain`, `coalfire-summary` and `coalfire-finding`, and rows name it in lower case; any other value is refused as before. The Searches' input schema lists both cases. No run configuration holds the class, so no configuration version moves for it. | George, Q209c, 2026-12-17. |
| req-coalfire-vdr-search-5 | Stores Nothing | Implemented | No runner writes a node or an edge. | |
| req-coalfire-vdr-search-6 | Summary Adds Up | Implemented | Each `coalfire-summary` view's counts sum to the number of `coalfire-pain` rows. | |

### Exposure Walk-Through
----
RID: `req-coalfire-vdr-finding`

Status: `Implemented`

One exposure, explained from the finding to its level, for a page opened from a row of the findings table.

#### Implementation

`module` Search runner `coalfire-finding` in `tap_plugin/coalfire_vdr/searches/finding.py`. Inputs: `finding_id`, then either `exposure_id` or `component_id` and `owner_id` (with an optional `container_id`), and `configuration_id` and `fedramp_class` as above. A source exposure (one vulnerability on every binary of one source package on a runner, `req-fedramp-20x-vdr-exposure-7`, George Q197, 2026-12-17) has no single component, so only `exposure_id` names it; `finding_id` may be any of its findings. Neither form given is refused. It returns the row's `breakdown` (the record of `rate`, one named field each) and its `steps`, in order: the vulnerability and its Base vector; the Environmental metrics stamp and its rationale; the Environmental score and band; the criticality and its basis; the calibration cell; the agency scope; the effect row; the N-level; the deadline. A step whose input is missing says so and names the setting that supplied the level. `tap_plugin/coalfire_vdr/walkthrough.py` builds the steps from the same record the other runners use.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-finding-1 | One Exposure | Implemented | The runner returns exactly the row that `coalfire-pain` returns for the same finding, component and owner. | |
| req-coalfire-vdr-finding-2 | Steps In Order | Implemented | A rated exposure returns the nine steps above in that order, each with its inputs and its result. | |
| req-coalfire-vdr-finding-3 | Missing Steps Say So | Implemented | An exposure rated with the configured level returns the steps it could take and, for each missing input, a step that names it. | |

### The Finding Panel
----
RID: `req-coalfire-vdr-panel-finding`

Status: `Implemented`

The walk-through needs a panel that lays out a breakdown and a list of steps. No panel of that shape exists outside another method's plugin, and this plugin is self-contained, so it ships its own.

#### Implementation

Panel type `coalfire_finding` (`tap_plugin/coalfire_vdr/panels/finding.py`, template `templates/coalfire_vdr/panels/finding.html`), linked to a `coalfire-finding` Search by `USES_SEARCH` and read through core's `fetch_panel_rows`. Core has no hook that checks a panel type's config when the panel is saved, so the config is checked each time the panel is drawn. Config `part`: `breakdown` shows one field to a line, each value linked to its step; `walkthrough` shows the steps, a description beside its values, each expandable. All text from the grid is escaped; the panel accepts no HTML from config or data. It is themed from the palette tokens and computes nothing.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-panel-finding-1 | Two Parts | Implemented | With `part` `breakdown` the panel renders the breakdown fields, with `walkthrough` the steps; with another value, or an unknown key, it says the config is invalid and draws nothing else. | |
| req-coalfire-vdr-panel-finding-2 | Escaped | Implemented | A stamp rationale containing markup is rendered as text. | |
| req-coalfire-vdr-panel-finding-3 | Computes Nothing | Implemented | Every value shown is a field of the linked Search's result. | |

### The Paper's Examples
----
RID: `req-coalfire-vdr-examples`

Status: `Implemented`

The paper works four examples. They are the acceptance test of the method. The paper prints bands and scores and no vectors, so the vectors below are chosen to give the paper's numbers.

#### Implementation

`tap_plugin/coalfire_vdr/tests/test_paper_examples.py` runs each example through `rate`, with the paper's tables as the tests state them and that example's own settings, and `tests/test_coalfire_eval.py` runs each through the action on the grid, with the seeded tables: `default_n_rating` and `unstated_agency_scope` are inputs of each case, as the paper's inputs are.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-examples-1 | Example A | Implemented | Criticality High, an Environmental score in the High band, more than one agency: effect Disruptive, N4. | |
| req-coalfire-vdr-examples-2 | Example B | Implemented | An unclassified asset: the configured level, with `criticality` named as missing. With `default_n_rating` `N3` the result is the paper's N3. | Ruled by the owner, 2026-12-11: each example is tested with its own configuration, so this one runs with `N3`. |
| req-coalfire-vdr-examples-3 | Example C | Implemented | Criticality Low. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` scores 9.8; with `CR:L/IR:L/AR:L`, 8.0; with `MAV:L/MPR:H/MC:L/MI:L/MA:L` added, 2.7, band Low: effect Minimal, N1. | The three scores are the paper's. |
| req-coalfire-vdr-examples-4 | Example D | Implemented | Criticality Moderate, band Medium: effect Narrow, N2. Reclassified High with more than one agency: effect Disruptive, N4. | |

### Opt-In Pages Bundle
----
RID: `req-coalfire-vdr-pages`

Status: `Implemented`

George, Q209 ("yes to all"), 2026-12-17: ship an opt-in GRIFT bundle of the plugin's own Search records and a minimal page with its finding panel, which a product's boot record turns on. Nothing is seeded unless the bundle is named.

#### Implementation

The `[grift]` bundle `pages` (`grift/pages.grift.json`, one batch with a fixed id) holds one `module` Search record per runner the manifest registers (`coalfire-pain`, `coalfire-summary`, `coalfire-assets` and `coalfire-finding`), and the page `/coalfire/finding`: a breakdown panel and a walk-through panel of the plugin's finding panel type, each reading the finding Search by `USES_SEARCH`. No Search record defaults a run configuration or a class: those belong to the instance, so the page passes them in its query string with the finding and the exposure. A `seed-plugin` step with no `bundle` imports every bundle of a plugin, so a boot record that seeds this plugin names each bundle it wants. The plugin's own CI record names all three, `pages` included, so CI proves the bundle imports. The playground's demo and codespace records named their bundles first (rampart-20x-playground-tap PR #213), so this bundle reaches no record that does not ask for it.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-coalfire-vdr-pages-1 | Imports And Names Only Its Runners | Implemented | The bundle imports through GRIFT; its Search records name exactly the runners the manifest registers; its panels are the plugin's finding panel. | George, Q209b. |
| req-coalfire-vdr-pages-2 | Opt-In | Implemented | The plugin's CI record seeds the plugin only by named bundles, so no record seeds `pages` without naming it. | |

### v0 Non-Goals
----
RID: `req-coalfire-vdr-nongoals`

Status: `Implemented`

This version does not: score CVSS 4.0 vectors, which are rated with the configured level (`req-coalfire-vdr-cvss4`); keep the paper's reduction history or next planned reduction beyond what the grid's history of an evaluation already records (`req-coalfire-vdr-reduction`); set likely exploitable or internet reachable (`req-coalfire-vdr-exploitability`); report or refuse unclassified assets beyond naming them in the rows (`req-coalfire-vdr-preclassify`); check that a criticality's basis does not restate the security requirements; ship pages or sample data, which belong to the product that installs the plugin; or change `fedramp_20x_vdr`, `stackarmor_vdr` or any other plugin.

## Model catalog

Superseded by the manifest as of v0.1.0: `tap-plugin.toml` lists the models and edges, and the classes describe themselves. The rows below keep only why each type exists.

| Model | Entity type | Category | Rationale |
| --- | --- | --- | --- |
| Coalfire Criticality | `coalfire_vdr__coalfire_criticality` | Evaluation input | The method's judgment of how much customers depend on an asset, on the method's own scale, kept apart from the asset. |
| Environmental Metrics | `coalfire_vdr__environmental_metrics` | Evaluation input | What the provider knows about an asset that CVSS needs, in CVSS's own notation. |
| Agency Scope | `coalfire_vdr__agency_scope` | Evaluation input | Whether one agency or more is affected through an asset. |
| Calibration Cell | `coalfire_vdr__calibration_cell` | Reference | One cell of the paper's calibration, readable and changeable with history. |
| Effect Level | `coalfire_vdr__effect_level` | Reference | One row of FedRAMP's effect-to-level table. |

## Edge types

| Edge | From → To | Properties | Rationale |
| --- | --- | --- | --- |
| `STAMPS_PROGRAM__coalfire_vdr` | any of the three stamps → `computing_core__program` | none | The stamp points at the thing it describes. |
| `STAMPS_HOST__coalfire_vdr` | any of the three stamps → `computing_core__host` | none | A host with no program the grid names can still be stamped. |
| `STAMPS_HOST_GROUP__coalfire_vdr` | any of the three stamps → `computing_core__host_group` | none | One stamp covers every member host, including ones added later. |

## Reference data

| Document | Contents | Seeded by |
| --- | --- | --- |
| `grift/calibration.grift.json` | The twelve calibration cells of `req-coalfire-vdr-calibration-1`. | The plugin. |
| `grift/effect-levels.grift.json` | The four effect rows of `req-coalfire-vdr-effect-levels-1`. | The plugin. |

Stamps and the action's run configuration are the instance's. The plugin writes, through the action, evaluations of scheme `coalfire` into `fedramp_20x_vdr` with their `EVALUATES_EXPOSURE` and `CITES_INPUT` edges; those types are the base's.
