"""Policy loader, validator, and hot-reload manager for AegisAgent."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional
import os
import threading
import yaml

from aegis.paths import detect_workspace_root
from aegis.models import CustomRule, PolicyConfig, ProfileConfig


DEFAULT_POLICY_PATH = Path(__file__).parent / "default_policy.yaml"


class PolicyManager:
    """Thread-safe security policy manager with YAML persistence and hot reload."""

    def __init__(self, policy_path: Optional[Path] = None) -> None:
        self._lock = threading.RLock()
        self._policy_path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
        self.workspace_auto = False
        self._config: PolicyConfig = self._load_from_disk()

    def _load_from_disk(self) -> PolicyConfig:
        if not self._policy_path.exists():
            cfg = PolicyConfig(
                profiles={"balanced": ProfileConfig()},
                active_profile="balanced",
            )
        else:
            raw = yaml.safe_load(self._policy_path.read_text(encoding="utf-8")) or {}
            cfg = PolicyConfig.model_validate(raw)
        self._resolve_workspace(cfg)
        return cfg

    def _resolve_workspace(self, cfg: PolicyConfig) -> None:
        """An explicit $AEGIS_WORKSPACE_ROOT or policy value wins; otherwise auto-detect."""
        if os.environ.get("AEGIS_WORKSPACE_ROOT", "").strip() or not cfg.workspace_root:
            self.workspace_auto = not os.environ.get("AEGIS_WORKSPACE_ROOT", "").strip()
            cfg.workspace_root = detect_workspace_root()
        else:
            self.workspace_auto = False

    def use_agent_cwd(self, cwd: Optional[str]) -> None:
        """Per-call workspace for hook-guard: the project the agent actually works in.
        Only applies when the workspace is auto-detected (never overrides a pinned value)."""
        if cwd and self.workspace_auto:
            with self._lock:
                self._config.workspace_root = detect_workspace_root(cwd)

    @property
    def config(self) -> PolicyConfig:
        with self._lock:
            return self._config

    @property
    def profile(self) -> ProfileConfig:
        with self._lock:
            return self._config.current_profile

    def reload(self) -> PolicyConfig:
        with self._lock:
            self._config = self._load_from_disk()
            return self._config

    def set_active_profile(self, profile_name: str) -> PolicyConfig:
        with self._lock:
            if profile_name not in self._config.profiles:
                raise ValueError(
                    f"Unknown profile '{profile_name}'. Available: {list(self._config.profiles.keys())}"
                )
            self._config.active_profile = profile_name
            return self._config

    def update_policy(self, updates: Dict[str, Any], persist: bool = False) -> PolicyConfig:
        with self._lock:
            merged = self._config.model_dump()
            for key, value in updates.items():
                if key == "profiles" and isinstance(value, dict):
                    for pname, pval in value.items():
                        if pname in merged["profiles"] and isinstance(pval, dict):
                            merged["profiles"][pname].update(pval)
                        else:
                            merged["profiles"][pname] = pval
                elif key == "risk_weights" and isinstance(value, dict):
                    for option, setting in value.items():
                        if option == "category_weights" and isinstance(setting, dict):
                            merged[key][option].update(setting)
                        else:
                            merged[key][option] = setting
                else:
                    merged[key] = value
            self._config = PolicyConfig.model_validate(merged)
            if "workspace_root" in updates:
                self.workspace_auto = not updates["workspace_root"]
            if not self._config.workspace_root:
                self._resolve_workspace(self._config)
            if persist:
                self.save_to_disk()
            return self._config

    def add_custom_rule(self, rule: CustomRule, persist: bool = False) -> PolicyConfig:
        with self._lock:
            self._config.custom_rules = [
                r for r in self._config.custom_rules if r.id != rule.id
            ]
            self._config.custom_rules.append(rule)
            if persist:
                self.save_to_disk()
            return self._config

    def delete_custom_rule(self, rule_id: str, persist: bool = False) -> PolicyConfig:
        with self._lock:
            self._config.custom_rules = [
                r for r in self._config.custom_rules if r.id != rule_id
            ]
            if persist:
                self.save_to_disk()
            return self._config

    def save_to_disk(self, target_path: Optional[Path] = None) -> None:
        with self._lock:
            path = target_path or self._policy_path
            data = self._config.model_dump(mode="json")
            if self.workspace_auto:
                data["workspace_root"] = None  # keep auto-detection; never persist a machine path
            path.write_text(
                yaml.safe_dump(data, allow_unicode=True, sort_keys=False),
                encoding="utf-8",
            )

    def resolve_tool_rule(self, tool_name: str) -> tuple[str, Dict[str, Any]]:
        """Resolve a tool name or alias to its canonical tool rule."""
        lower = tool_name.strip().lower()
        with self._lock:
            for canonical, rule in self._config.tool_rules.items():
                if canonical.lower() == lower:
                    return canonical, rule
                aliases = [a.lower() for a in rule.get("aliases", [])]
                if lower in aliases:
                    return canonical, rule
                # Fuzzy substring match for common prefixed MCP tools e.g. mcp__shell__exec
                for alias in [canonical.lower(), *aliases]:
                    if lower.endswith(f"__{alias}") or lower.endswith(f"_{alias}") or lower.endswith(f".{alias}"):
                        return canonical, rule
        return tool_name, {"risk_tier": "unknown"}
