"""RedCell configuration.

The config file lives at ``~/.config/redcell/config.json`` and is written
with mode 0600 because it may contain provider API keys. Keys are never
printed or logged by this module.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

__all__ = ["default_config_path", "get_default_config", "load_config", "save_config"]


def default_config_path() -> Path:
    """Return the default config file path (``~/.config/redcell/config.json``)."""
    return Path.home() / ".config" / "redcell" / "config.json"


def get_default_config() -> dict:
    """Return a fresh default configuration dictionary."""
    return {
        "providers": [
            {
                "kind": "openai-compatible",
                "base_url": "http://localhost:11434/v1",
                "api_key": "",
                "model": "llama3.1",
            }
        ],
        "runtime": {"kind": "docker", "image": "python:3.12-slim"},
        "dashboard_port": 8080,
    }


def load_config(path=None) -> dict:
    """Load config from *path* (default: :func:`default_config_path`).

    A missing file returns :func:`get_default_config()`. A file that exists
    but contains invalid JSON raises ``ValueError`` with a clear message
    instead of silently falling back to defaults.
    """
    cfg_path = Path(path) if path is not None else default_config_path()
    if not cfg_path.exists():
        return get_default_config()
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in config file {cfg_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Config file {cfg_path} must contain a JSON object")
    return data


def save_config(cfg: dict, path=None) -> Path:
    """Save *cfg* as JSON to *path* (default: :func:`default_config_path`).

    Parent directories are created as needed and the file is chmodded to
    0o600 so a stored API key is not world-readable. Returns the path used.
    """
    cfg_path = Path(path) if path is not None else default_config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    return cfg_path
