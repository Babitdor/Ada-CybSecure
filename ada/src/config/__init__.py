"""Config Loader Service.

Mirrors apps/worker/src/services/config-loader.ts
"""

from ada.src.config.parser import Config as Config, distribute_config, parse_config, parse_config_yaml
from ada.src.types import CONFIG_NOT_FOUND, CONFIG_PARSE_ERROR, DistributedConfig, PentestError


class ConfigLoaderService:
    """Service for loading and distributing configuration files."""

    async def load(self, config_path: str) -> DistributedConfig:
        """Load and distribute a config from file path. Raises PentestError on failure."""
        config = await parse_config(config_path)
        return distribute_config(config)

    async def load_from_yaml(self, config_yaml: str) -> DistributedConfig:
        """Load and distribute a config from raw YAML string. Raises PentestError on failure."""
        config = parse_config_yaml(config_yaml)
        return distribute_config(config)

    async def load_optional(
        self,
        config_path: str | None = None,
        config_data: DistributedConfig | None = None,
        config_yaml: str | None = None,
    ) -> DistributedConfig | None:
        """Load config from first available source: data > yaml > path > None."""
        if config_data is not None:
            return config_data
        if config_yaml is not None:
            return await self.load_from_yaml(config_yaml)
        if config_path is not None:
            return await self.load(config_path)
        return None
