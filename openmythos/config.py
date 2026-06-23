"""Configuration loading and persistence for OpenMythos.

The project has three configuration layers:

1. package defaults in ``config/default_config.yaml``;
2. user overrides in ``~/.openmythos/config.yaml``;
3. environment variables / CLI flags for one-off runs.

Keeping that merge logic in one module prevents the CLI, TUI, and chat modes
from each inventing their own config precedence rules.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

_PKG_ROOT = Path(__file__).parent.parent
_SOURCE_DEFAULT_CFG = _PKG_ROOT / "config" / "default_config.yaml"
_INSTALLED_DEFAULT_CFG = Path(sys.prefix) / "share" / "openmythos" / "config" / "default_config.yaml"
_DEFAULT_CFG = _SOURCE_DEFAULT_CFG if _SOURCE_DEFAULT_CFG.is_file() else _INSTALLED_DEFAULT_CFG
_USER_CFG_DIR = Path.home() / ".openmythos"
_USER_CFG = _USER_CFG_DIR / "config.yaml"
_LEGACY_USER_CFG = Path.home() / ".socrates-kit" / "config.yaml"

@dataclass
class LLMConfig:
    """Connection and generation settings for an OpenAI-compatible chat API."""

    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o"
    api_key: str = ""
    temperature: float = 0.1
    max_tokens: int = 8192
    timeout: int = 120

@dataclass
class CVEConfig:
    """Settings for CVE lookups, record generation, and submission."""

    nvd_api_key: str = ""
    results_per_page: int = 10
    github_token: str = ""
    github_repo: str = ""
    reporter_name: str = ""
    reporter_org: str = ""
    auto_request_cve: bool = True

@dataclass
class AppConfig:
    """Top-level runtime configuration shared by all modes."""

    llm: LLMConfig = field(default_factory=LLMConfig)
    cve: CVEConfig = field(default_factory=CVEConfig)
    output_dir: str = "~/.openmythos/output"
    max_loop_iterations: int = 0
    confirm_dangerous: bool = True

    @property
    def output_path(self) -> Path:
        """Return the expanded output directory as a ``Path``."""
        return Path(self.output_dir).expanduser()

    def to_dict(self) -> dict:
        """Convert dataclass config back to a serializable dictionary."""
        return {
            "llm": {
                "base_url": self.llm.base_url,
                "model": self.llm.model,
                "api_key": self.llm.api_key,
                "temperature": self.llm.temperature,
                "max_tokens": self.llm.max_tokens,
                "timeout": self.llm.timeout,
            },
            "cve": {
                "nvd_api_key": self.cve.nvd_api_key,
                "results_per_page": self.cve.results_per_page,
                "github_token": self.cve.github_token,
                "github_repo": self.cve.github_repo,
                "reporter_name": self.cve.reporter_name,
                "reporter_org": self.cve.reporter_org,
                "auto_request_cve": self.cve.auto_request_cve,
            },
            "output_dir": self.output_dir,
            "max_loop_iterations": self.max_loop_iterations,
            "confirm_dangerous": self.confirm_dangerous,
        }

def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge a user config dictionary into the default config."""
    result = base.copy()
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result

def load_config(
    override_base_url: Optional[str] = None,
    override_model: Optional[str] = None,
    override_api_key: Optional[str] = None,
) -> AppConfig:
    """Load config using defaults, user config, environment, and CLI overrides.

    Later sources intentionally win over earlier sources. For example, a
    ``--model`` CLI flag should override both the user config file and the
    packaged default.
    """
    with open(_DEFAULT_CFG) as f:
        data = yaml.safe_load(f) or {}

    user_config_path = _USER_CFG if _USER_CFG.exists() else _LEGACY_USER_CFG
    if user_config_path.exists():
        with open(user_config_path) as f:
            user_data = yaml.safe_load(f) or {}
            data = _deep_merge(data, user_data)

    if api_key := (os.getenv("OPENMYTHOS_API_KEY", "") or os.getenv("SOCRATES_API_KEY", "")):
        data.setdefault("llm", {})["api_key"] = api_key
    if base_url := (os.getenv("OPENMYTHOS_BASE_URL", "") or os.getenv("SOCRATES_BASE_URL", "")):
        data.setdefault("llm", {})["base_url"] = base_url
    if model := (os.getenv("OPENMYTHOS_MODEL", "") or os.getenv("SOCRATES_MODEL", "")):
        data.setdefault("llm", {})["model"] = model
    if github_token := (
        os.getenv("OPENMYTHOS_GH_TOKEN", "")
        or os.getenv("SOCRATES_GH_TOKEN", "")
        or os.getenv("GITHUB_TOKEN", "")
    ):
        data.setdefault("cve", {})["github_token"] = github_token

    llm_data = data.get("llm", {})
    if override_api_key:
        llm_data["api_key"] = override_api_key
    if override_base_url:
        llm_data["base_url"] = override_base_url
    if override_model:
        llm_data["model"] = override_model

    llm_cfg = LLMConfig(
        base_url = llm_data.get("base_url", "https://api.openai.com/v1"),
        model = llm_data.get("model", "gpt-4o"),
        api_key = llm_data.get("api_key", ""),
        temperature = llm_data.get("temperature", 0.1),
        max_tokens = llm_data.get("max_tokens", 8192),
        timeout = llm_data.get("timeout", 120),
    )
    cve_data = data.get("cve", {})
    cve_cfg = CVEConfig(
        nvd_api_key = cve_data.get("nvd_api_key", ""),
        results_per_page = cve_data.get("results_per_page", 10),
        github_token = cve_data.get("github_token", ""),
        github_repo = cve_data.get("github_repo", ""),
        reporter_name = cve_data.get("reporter_name", ""),
        reporter_org = cve_data.get("reporter_org", ""),
        auto_request_cve = cve_data.get("auto_request_cve", True),
    )
    output_dir = data.get("output_dir", "~/.openmythos/output")
    if user_config_path == _LEGACY_USER_CFG and output_dir == "~/.socrates-kit/output":
        output_dir = "~/.openmythos/output"

    return AppConfig(
        llm = llm_cfg,
        cve = cve_cfg,
        output_dir = output_dir,
        max_loop_iterations = data.get("max_loop_iterations", 200),
        confirm_dangerous = data.get("confirm_dangerous", True),
    )

def save_config(cfg: AppConfig) -> None:
    """Persist the current config to the user's OpenMythos config file."""
    _USER_CFG_DIR.mkdir(parents=True, exist_ok=True)
    with open(_USER_CFG, "w") as f:
        yaml.dump(cfg.to_dict(), f, default_flow_style=False)
