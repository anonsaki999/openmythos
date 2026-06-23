"""Per-session memory that records what the agent did during a run."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

@dataclass
class ActionRecord:
    """One tool invocation and its result for a single loop iteration."""

    iteration: int
    tool_name: str
    params: dict
    output: str
    success: bool
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> dict:
        """Serialize the record into the session JSON format."""
        return {
            "iteration": self.iteration,
            "tool": self.tool_name,
            "params": self.params,
            "output": self.output,
            "success": self.success,
            "ts": self.timestamp,
        }

@dataclass
class LLMMessage:
    """A lightweight LLM message log entry.

    The current session save format focuses on actions, but this structure is
    kept for modes that want to capture raw assistant/user messages later.
    """

    role: str
    content: str
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> dict:
        """Serialize the message with its timestamp."""
        return {"role": self.role, "content": self.content, "ts": self.timestamp}

class SessionMemory:
    """Mutable run log for one OpenMythos operation.

    Agent loops use this object as their durable audit trail: iteration count,
    tool calls, outputs, and final save path all live here.
    """

    def __init__(self, session_id: str, output_dir: Path) -> None:
        """Create an empty run log for ``session_id``."""
        self.session_id = session_id
        self.output_dir = output_dir
        self.started_at = datetime.utcnow().isoformat()
        self.actions: list[ActionRecord] = []
        self.llm_log: list[dict] = []
        self._iteration = 0

    def next_iteration(self) -> int:
        """Advance the loop counter and return the new iteration number."""
        self._iteration += 1
        return self._iteration

    @property
    def iteration(self) -> int:
        """Return the current loop iteration without incrementing it."""
        return self._iteration

    def add_action(
        self,
        tool_name: str,
        params: dict,
        output: str,
        success: bool = True,
    ) -> None:
        """Append a completed tool call to the session history."""
        self.actions.append(
            ActionRecord(
                iteration = self._iteration,
                tool_name = tool_name,
                params = params,
                output = output,
                success = success,
            )
        )

    def add_llm_message(self, msg: dict) -> None:
        """Record a raw LLM message for future debugging or replay."""
        self.llm_log.append(msg)

    def recent_summary(self, last_n: int = 5) -> str:
        """Summarize recent tool activity for prompts or debugging output."""
        recent = self.actions[-last_n:]
        if not recent:
            return "No actions taken yet."
        lines = []
        for r in recent:
            snippet = r.output[:300].replace("\n", " ") if r.output else ""
            status = "OK" if r.success else "FAIL"
            lines.append(f" [{status}] iter={r.iteration} {r.tool_name}({r.params}) -> {snippet}")
        return "\n".join(lines)

    def full_tool_output(self) -> str:
        """Concatenate every tool output into a report-friendly block."""
        return "\n\n".join(
            f"=== {r.tool_name} ===\n{r.output}" for r in self.actions
        )

    def save(
        self,
        goal_dict: Optional[dict] = None,
        final_report: Optional[dict] = None,
    ) -> Path:
        """Write the session record to ``session-<id>.json`` and return it."""
        self.output_dir.mkdir(parents=True, exist_ok=True)
        path = self.output_dir / f"session-{self.session_id}.json"
        payload = {
            "session_id": self.session_id,
            "started_at": self.started_at,
            "ended_at": datetime.utcnow().isoformat(),
            "iterations": self._iteration,
            "goal": goal_dict or {},
            "actions": [a.to_dict() for a in self.actions],
        }
        if final_report is not None:
            payload["final_report"] = final_report
        with open(path, "w") as f:
            json.dump(payload, f, indent=2)
        return path
