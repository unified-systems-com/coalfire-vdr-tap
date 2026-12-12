# coalfire-vdr-tap

FedRAMP's Consolidated Rules for 2026 ask a provider to rate the Potential Agency Impact (PAIN, N1 to N5) of every detected vulnerability, and do not prescribe how to get from a vulnerability on an asset to a rating. Coalfire has published a methodology that does: [*Coalfire's stance on Potential Agency Impact (PAIN) ratings*](https://cdn.coalfire.com/prod/resources/Whitepapers/White-Paper-Coalfire-PAIN-Rating_2026-9-30.pdf) (September 2026). This plugin implements that method on [TAP](https://github.com/unified-systems-com/tap), using data from the grid.

The method crosses an asset's criticality with the CVSS Environmental severity of the finding on that asset to get a customer effect, and combines the effect with the number of agencies affected to get the N-level.

## What this plugin owns

Everything the method reads about an asset, and the method itself:

- three stamps an asset can carry: its criticality, its CVSS Environmental metrics and its agency scope;
- the paper's calibration table and FedRAMP's effect-to-level table, as data on the grid;
- the CVSS 3.0 and 3.1 Environmental score and the rating, as pure code;
- the action that writes the result, and the Searches and panel that explain it.

The plugin is self-contained: it changes no other plugin and reads no other method's records.

## What lives elsewhere

- Which exposures exist, who owns them, the PAIN levels, the remediation timeframes, deadlines, incidents and report documents: [`fedramp_20x_vdr`](https://github.com/unified-systems-com/fedramp-20x-vdr-tap). This plugin writes its result there as the evaluations of scheme `coalfire`, so it sits beside any other method.
- Pages and sample data: the product that installs the plugin.

## Two things that differ from the paper, on purpose

- The paper assigns N3 when an asset is unclassified or its Environmental score was not computed. N3 is the level for an effect on one agency, which a multi-tenant offering rarely is. This plugin has no built-in fallback: the level is a required setting of the run configuration (`default_n_rating`), and every result that used it names the missing input.
- An asset with no agency scope stamp takes its scope from a second required setting (`unstated_agency_scope`).

## Status

The [specification](specs/spec-coalfire-vdr-v0.md) is the place to start; its requirement table says what is built. Built so far: the three stamps, the two tables with their seed bundles, the three stamp edges, stamp resolution, the Environmental score, the rating, the paper's four worked examples as tests, and the `coalfire_eval` action that writes the result. The action's deadline is provisional until it is measured and approved. Not built yet: the Searches and the panel. Nothing is released.

## Running the tests

The suite runs in the stack of the in-package `ci` boot record (`tap_plugin/coalfire_vdr/boot/ci.boot.json`), as `pytest --pyargs tap_plugin.coalfire_vdr`. The repository's CI does this on every pull request.

## License

Apache-2.0.
