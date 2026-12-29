"""Configuration loader for VOS."""

import os
from pathlib import Path
from typing import Any

import yaml


class Config:
    """Configuration manager for VOS."""

    def __init__(self, config_path: str | None = None):
        self._data: dict[str, Any] = {}
        self._config_path = config_path or self._default_config_path()
        self._load()

    def _default_config_path(self) -> Path:
        """Get the default configuration file path."""
        vos_dir = Path.home() / ".vos"
        return vos_dir / "config.yaml"

    @staticmethod
    def _load_dotenv() -> None:
        """Load KEY=VALUE pairs from .env files without overriding real env vars."""
        candidates = [
            Path.cwd() / ".env",
            Path(__file__).resolve().parents[2] / ".env",
            Path.home() / ".vos" / ".env",
        ]
        seen: set[Path] = set()
        for env_path in candidates:
            try:
                resolved = env_path.resolve()
            except OSError:
                continue
            if resolved in seen or not resolved.is_file():
                continue
            seen.add(resolved)
            try:
                for raw_line in resolved.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    if line.startswith("export "):
                        line = line[len("export "):].strip()
                    key, _, value = line.partition("=")
                    key = key.strip()
                    value = value.strip().strip('"').strip("'")
                    if key and os.environ.get(key) is None:
                        os.environ[key] = value
            except OSError:
                continue

    def _load(self) -> None:
        """Load configuration from file and environment."""
        # Load .env files first so provider API keys are visible to env overrides
        self._load_dotenv()

        # Start with defaults
        self._data = self._get_defaults()

        # Load from file if exists
        if self._config_path.exists():
            with open(self._config_path) as f:
                file_config = yaml.safe_load(f) or {}
                self._merge(self._data, file_config)

        # Override with environment variables
        self._apply_env_overrides()

    def _get_defaults(self) -> dict[str, Any]:
        """Get default configuration values."""
        return {
            "database": {
                "url": os.environ.get(
                    "VOS_DATABASE_URL",
                    f"sqlite:///{Path.home() / '.vos' / 'vos.db'}"
                ),
            },
            "llm": {
                "default_provider": os.environ.get("VOS_LLM_PROVIDER", "openrouter"),
                "fallback_provider": "nvidia",
                "providers": {
                    "openrouter": {
                        "enabled": True,
                        "api_key_env": "OPENROUTER_API_KEY",
                        "model": os.environ.get("VOS_OPENROUTER_MODEL", ""),
                    },
                    "nvidia": {
                        "enabled": True,
                        "api_key_env": "NVIDIA_API_KEY",
                        "model": os.environ.get("VOS_NVIDIA_MODEL", ""),
                    },
                    "groq": {
                        "enabled": False,
                        "api_key_env": "GROQ_API_KEY",
                        "model": os.environ.get("VOS_GROQ_MODEL", "openai/gpt-oss-120b"),
                    },
                    "freellmapi": {
                        "enabled": False,
                        "api_key_env": "FREELLMAPI_KEY",
                        "model": os.environ.get("VOS_FREELLMAPI_MODEL", "auto"),
                    },
                },
            },
            "agents": {
                "max_concurrent": 5,
                "token_budget": 100000,
                "time_limit_seconds": 3600,
                "retry_limit": 3,
            },
            "sandbox": {
                "enabled": True,
                "type": "docker",
                "timeout_seconds": 300,
                "network_access": False,
            },
            "logging": {
                "level": os.environ.get("VOS_LOG_LEVEL", "INFO"),
                "format": "json",
                "file": str(Path.home() / ".vos" / "logs" / "vos.log"),
            },
            "storage": {
                "data_dir": str(Path.home() / ".vos"),
                "repositories_dir": str(Path.home() / ".vos" / "repositories"),
                "investigations_dir": str(Path.home() / ".vos" / "investigations"),
                "artifacts_dir": str(Path.home() / ".vos" / "artifacts"),
            },
        }

    def _merge(self, base: dict, override: dict) -> None:
        """Recursively merge override into base."""
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._merge(base[key], value)
            else:
                base[key] = value

    def _apply_env_overrides(self) -> None:
        """Apply environment variable overrides and load stored API keys."""
        # Database
        if db_url := os.environ.get("VOS_DATABASE_URL"):
            self._data["database"]["url"] = db_url

        # LLM providers - enable and load API keys from env vars
        providers = self._data["llm"].setdefault("providers", {})
        default_models = {
            "freellmapi": os.environ.get("VOS_FREELLMAPI_MODEL", "auto"),
            "groq": "openai/gpt-oss-120b",
        }
        # Ensure built-in providers exist even for older config files
        for provider, default_model in default_models.items():
            cfg = providers.setdefault(
                provider,
                {"enabled": False, "api_key_env": f"{provider.upper()}_API_KEY", "model": default_model},
            )
            if not cfg.get("model"):
                cfg["model"] = default_model

        for provider, provider_cfg in list(providers.items()):
            env_var = provider_cfg.get("api_key_env") or f"{provider.upper()}_API_KEY"
            api_key = os.environ.get(env_var)
            if api_key:
                provider_cfg["enabled"] = True
                # Store the API key in config for persistence
                provider_cfg["api_key"] = api_key

        # Also load stored API keys from config file
        for provider_name, provider_cfg in self._data["llm"].get("providers", {}).items():
            env_var = provider_cfg.get("api_key_env") or f"{provider_name.upper()}_API_KEY"
            stored_key = provider_cfg.get("api_key", "")
            if stored_key and not os.environ.get(env_var):
                # Use stored key if env var not set
                os.environ[env_var] = stored_key

        # Logging
        if log_level := os.environ.get("VOS_LOG_LEVEL"):
            self._data["logging"]["level"] = log_level

    def get(self, key: str, default: Any = None) -> Any:
        """Get a configuration value by dot-notation key."""
        keys = key.split(".")
        value = self._data
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value

    def set(self, key: str, value: Any) -> None:
        """Set a configuration value by dot-notation key."""
        keys = key.split(".")
        data = self._data
        for k in keys[:-1]:
            if k not in data:
                data[k] = {}
            data = data[k]
        data[keys[-1]] = value

    def save(self, path: str | None = None) -> None:
        """Save configuration to file."""
        save_path = Path(path) if path else self._config_path
        save_path.parent.mkdir(parents=True, exist_ok=True)
        with open(save_path, "w") as f:
            yaml.dump(self._data, f, default_flow_style=False)

    @property
    def data(self) -> dict[str, Any]:
        """Get all configuration data."""
        return self._data


# Global config instance
_config: Config | None = None


def get_config() -> Config:
    """Get or create the global config instance."""
    global _config
    if _config is None:
        _config = Config()
    return _config


def set_config(config: Config) -> None:
    """Set the global config instance."""
    global _config
    _config = config