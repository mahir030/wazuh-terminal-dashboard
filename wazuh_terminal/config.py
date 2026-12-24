from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import tomllib

from dotenv import load_dotenv

from .errors import ConfigurationError


PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class ServiceConfig:
    url: str
    username: str
    password: str
    ca_file: Path


@dataclass(frozen=True)
class AppConfig:
    manager: ServiceConfig
    indexer: ServiceConfig
    timeout_seconds: int
    refresh_seconds: int


def _path(value: str) -> Path:
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    return candidate.resolve()


def _required_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value or value.startswith("your-"):
        raise ConfigurationError(
            f"Missing {name}. Copy .env.example to .env and replace its placeholder."
        )
    return value


def _service_url(section: dict[str, object], name: str) -> str:
    value = str(section.get("url", "")).strip().rstrip("/")
    if not value.startswith("https://") or "your-" in value:
        raise ConfigurationError(
            f"Set [{name}].url in config.toml to the service HTTPS URL."
        )
    return value


def _ca_path(section: dict[str, object], name: str) -> Path:
    value = str(section.get("ca_file", "")).strip()
    if not value:
        raise ConfigurationError(f"Set [{name}].ca_file in config.toml.")
    path = _path(value)
    if not path.is_file():
        raise ConfigurationError(
            f"TLS CA file not found for {name}: {path}. Copy the verified CA file instead of disabling TLS."
        )
    return path


def load_config(config_path: Path | None = None) -> AppConfig:
    load_dotenv(PROJECT_ROOT / ".env")
    path = config_path or PROJECT_ROOT / "config.toml"
    if not path.is_file():
        raise ConfigurationError(f"Configuration file not found: {path}")

    try:
        with path.open("rb") as handle:
            raw = tomllib.load(handle)
    except tomllib.TOMLDecodeError as error:
        raise ConfigurationError(f"Invalid TOML in {path}: {error}") from error

    manager_raw = raw.get("manager", {})
    indexer_raw = raw.get("indexer", {})
    client_raw = raw.get("client", {})
    if not isinstance(manager_raw, dict) or not isinstance(indexer_raw, dict):
        raise ConfigurationError("config.toml needs [manager] and [indexer] tables.")
    if not isinstance(client_raw, dict):
        raise ConfigurationError("config.toml [client] must be a table.")

    manager_username = str(manager_raw.get("username", "wazuh")).strip()
    if not manager_username:
        raise ConfigurationError("Set [manager].username in config.toml.")

    try:
        timeout = int(client_raw.get("timeout_seconds", 15))
        refresh = int(client_raw.get("refresh_seconds", 10))
    except (TypeError, ValueError) as error:
        raise ConfigurationError("Client timeout and refresh values must be integers.") from error
    if timeout < 1:
        raise ConfigurationError("timeout_seconds must be at least 1.")
    if refresh < 5:
        raise ConfigurationError("refresh_seconds must be at least 5.")

    return AppConfig(
        manager=ServiceConfig(
            url=_service_url(manager_raw, "manager"),
            username=manager_username,
            password=_required_env("WAZUH_MANAGER_API_PASSWORD"),
            ca_file=_ca_path(manager_raw, "manager"),
        ),
        indexer=ServiceConfig(
            url=_service_url(indexer_raw, "indexer"),
            username=_required_env("WAZUH_INDEXER_USER"),
            password=_required_env("WAZUH_INDEXER_PASS"),
            ca_file=_ca_path(indexer_raw, "indexer"),
        ),
        timeout_seconds=timeout,
        refresh_seconds=refresh,
    )
