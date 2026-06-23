"""Goal data model used by chat, TUI, and agent loops."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Literal

@dataclass
class GoalConfig:
    """A normalized operation goal passed from UI/mode code into the agent.

    The LLM may generate this object from natural language, or the TUI may
    create it from form fields. Once created, every loop receives the same
    structure: target, objective, category, scope/constraints, and optional CVE
    or step context.
    """

    target: str
    objective: str
    attack_category: str
    scope: list[str] = field(default_factory=list)
    constraints: list[str] = field(default_factory=list)
    mode: Literal["chat", "tui"] = "chat"

    cve_context: list[dict] = field(default_factory=list)
    attack_steps: list[str] = field(default_factory=list)

    session_id: str = ""
    preferred_language: str = "English"

    def to_dict(self) -> dict:
        """Serialize the goal for saved sessions and UI panels."""
        return {
            "target": self.target,
            "objective": self.objective,
            "attack_category": self.attack_category,
            "scope": self.scope,
            "constraints": self.constraints,
            "mode": self.mode,
            "cve_context": self.cve_context,
            "attack_steps": self.attack_steps,
            "session_id": self.session_id,
            "preferred_language": self.preferred_language,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "GoalConfig":
        """Build a goal from LLM JSON or a saved session payload."""
        return cls(
            target = data.get("target", ""),
            objective = data.get("objective", ""),
            attack_category = data.get("attack_category", "recon"),
            scope = data.get("scope", []),
            constraints = data.get("constraints", []),
            mode = data.get("mode", "chat"),
            cve_context = data.get("cve_context", []),
            attack_steps = data.get("attack_steps", []),
            session_id = data.get("session_id", ""),
            preferred_language = data.get("preferred_language", "English"),
        )

    def to_prompt(self) -> str:
        """Render the goal in a compact format suitable for system prompts."""
        lines = [
            f"TARGET: {self.target}",
            f"OBJECTIVE: {self.objective}",
            f"CATEGORY: {self.attack_category}",
        ]
        if self.scope:
            lines.append(f"SCOPE: {', '.join(self.scope)}")
        if self.constraints:
            lines.append(f"CONSTRAINTS: {', '.join(self.constraints)}")
        if self.attack_steps:
            lines.append("ATTACK PLAN:")
            for i, step in enumerate(self.attack_steps, 1):
                lines.append(f" {i}. {step}")
        if self.cve_context:
            lines.append(f"RELEVANT CVEs: {len(self.cve_context)} loaded (see context)")
            for cve in self.cve_context[:5]:
                cve_id = cve.get("id", "")
                desc = cve.get("description", "")[:120]
                lines.append(f" - {cve_id}: {desc}")
        lines.append(f"OUTPUT LANGUAGE: {self.preferred_language}")
        return "\n".join(lines)

    def to_json(self, indent: int = 2) -> str:
        """Return a pretty JSON representation for display/debugging."""
        return json.dumps(self.to_dict(), indent=indent)

VALID_CATEGORIES = {
    "recon", "web", "exploit", "password",
    "network", "post_exploit", "osint", "code_audit",
    "chain_exploit",
}

def validate_goal(goal: GoalConfig) -> list[str]:
    """Return human-readable validation errors for incomplete goals."""
    errors: list[str] = []
    if not goal.target.strip():
        errors.append("target is required")
    if not goal.objective.strip():
        errors.append("objective is required")
    if goal.attack_category not in VALID_CATEGORIES:
        errors.append(
            f"attack_category must be one of: {', '.join(sorted(VALID_CATEGORIES))}"
        )
    return errors
