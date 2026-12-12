"""TAP Coalfire VDR plugin AppConfig."""

from tap_plugins.base import TapPluginConfig


class CoalfireVdrConfig(TapPluginConfig):
    """The method plugin: its stamps and tables, and the action that records its result."""

    def ready(self) -> None:
        # Base ready() loads tap-plugin.toml and registers what the manifest declares.
        super().ready()

        # The evaluation action (req-coalfire-vdr-eval): the method's N-level for every open exposure as a
        # vdr_evaluation of scheme `coalfire`, and the registration that binds the scheme to it.
        from tap_plugin.coalfire_vdr.actions.coalfire_eval import (
            ACTION_KEY,
            ACTION_SCOPE,
            DOCUMENTED_DEFAULTS,
            EVALUATOR,
            SCHEME,
            CoalfireEvalAction,
        )
        from tap_plugin.fedramp_20x_vdr.methods import register_method

        from tap_cares.registry import register_action

        register_action(
            ACTION_KEY,
            CoalfireEvalAction,
            # Stable scope (the plugin slug), so the action's derived entity id survives module renames.
            scope=ACTION_SCOPE,
            name="Coalfire VDR Evaluations",
            description=(
                "Rates every open VDR exposure with the Coalfire PAIN method and writes the result as a VDR "
                "evaluation of scheme coalfire, citing the stamps, the vulnerability and the table rows the level "
                "was computed from. Re-sends only what changed. Run it after the exposure collector. Reads the "
                "grid, calls no external service and needs no credential."
            ),
        )
        # The base stores the pair as the scheme's writer and does not look it up among collectors, so an action
        # registers as one. A person's evidence never backs a factor of the method's own evaluations: they are its
        # result, re-sent each time it changes (accepts_evidence=False).
        register_method(
            scheme=SCHEME,
            evaluator=EVALUATOR,
            collector=(ACTION_SCOPE, ACTION_KEY),
            accepts_evidence=False,
            # The names an evaluation may put in `method_defaults`: the action's two required settings.
            documented_defaults=DOCUMENTED_DEFAULTS,
        )
