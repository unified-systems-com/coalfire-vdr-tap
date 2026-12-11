"""TAP Coalfire VDR plugin AppConfig."""

from tap_plugins.base import TapPluginConfig


class CoalfireVdrConfig(TapPluginConfig):
    """The method plugin. This release holds the pure method code; its models, action, Searches and panel follow."""

    def ready(self) -> None:
        # Base ready() loads tap-plugin.toml and registers what the manifest declares.
        super().ready()
