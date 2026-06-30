"""Config Loader Service.

Mirrors apps/worker/src/services/config-loader.ts

Wraps parse_config + distribute_config with Result type for explicit error handling.
"""

from ada.src.config.parser import Config as Config, distribute_config, parse_config, parse_config_yaml
from ada.src.types.config import DistributedConfig
from ada.src.types.errors import ErrorCode, PentestError
from ada.src.types.result import Result, err, ok


class ConfigLoaderService:
    """Service for loading and distributing configuration files."""

    async def load(self, config_path: str) -> Result[DistributedConfig, PentestError]:
        """Load and distribute a config from file path."""
        try:
            config = await parse_config(config_path)
            distributed = distribute_config(config)
            return ok(distributed)
        except PentestError:
            raise
        except Exception as e:
            error_msg = str(e)
            code = ErrorCode.CONFIG_PARSE_ERROR
            if "not found" in error_msg.lower() or "no such file" in error_msg.lower():
                code = ErrorCode.CONFIG_NOT_FOUND
            return err(
                PentestError(
                    f"Failed to load config {config_path}: {error_msg}",
                    "config",
                    False,
                    {"config_path": config_path, "original_error": error_msg},
                    code,
                )
            )

    async def load_from_yaml(self, config_yaml: str) -> Result[DistributedConfig, PentestError]:
        """Load and distribute a config from raw YAML string."""
        try:
            config = parse_config_yaml(config_yaml)
            distributed = distribute_config(config)
            return ok(distributed)
        except PentestError:
            raise
        except Exception as e:
            return err(
                PentestError(
                    f"Failed to parse YAML config: {e}",
                    "config",
                    False,
                    {"original_error": str(e)},
                    ErrorCode.CONFIG_PARSE_ERROR,
                )
            )

    async def load_optional(
        self,
        config_path: str | None = None,
        config_data: DistributedConfig | None = None,
        config_yaml: str | None = None,
    ) -> Result[DistributedConfig | None, PentestError]:
        """Load config from first available source: data > yaml > path > None."""
        if config_data is not None:
            return ok(config_data)
        if config_yaml is not None:
            return await self.load_from_yaml(config_yaml)
        if config_path is not None:
            return await self.load(config_path)
        return ok(None)
