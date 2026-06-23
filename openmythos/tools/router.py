"""LLM-based routing from user objectives to tool categories."""

from __future__ import annotations

import json

from rich.console import Console

from openmythos.llm.client import LLMClient
from openmythos.llm.prompts import ROUTER_SYSTEM, ROUTER_USER_TMPL
from openmythos.tools.registry import CATEGORY_DESCRIPTIONS, get_category_tools, get_code_audit_tools
from openmythos.ui.panels import routing_panel

class ToolRouter:
    """Classify a goal and expose the matching tool schemas."""

    def __init__(self, llm: LLMClient, console: Console) -> None:
        """Store dependencies used for classification and UI feedback."""
        self.llm = llm
        self.console = console

    async def classify(self, objective: str, target: str = "") -> tuple[str, str]:
        """Return ``(category, reason)`` for the objective.

        The router asks the LLM for JSON. If parsing fails or the category is
        not recognized, it falls back to ``recon`` so the CLI can still proceed
        with a conservative starting toolkit.
        """
        prompt = ROUTER_USER_TMPL.format(objective=objective, target=target)
        messages = [
            {"role": "system", "content": ROUTER_SYSTEM},
            {"role": "user", "content": prompt},
        ]

        try:
            resp = await self.llm.chat(messages, tools=None, stream=False)
            text = resp.content.strip()

            data: dict = {}
            if "```" in text:
                for block in text.split("```"):
                    block = block.strip()
                    if block.startswith("json"):
                        block = block[4:].strip()
                    try:
                        data = json.loads(block)
                        break
                    except Exception:
                        pass
            if not data:
                data = json.loads(text)

            category = data.get("category", "recon").strip().lower().replace("-", "_")
            reason = data.get("reason", "No reason provided.")

            if category not in CATEGORY_DESCRIPTIONS:
                category = "recon"
                reason = "Defaulted to recon category was invalid."

        except Exception as exc:
            category = "recon"
            reason = f"Classification failed ({exc}), defaulted to recon."

        self.console.print(routing_panel(category, reason))
        return category, reason

    def get_tools(self, category: str) -> list[dict]:
        """Return OpenAI tool schemas for a validated category."""
        if category == "code_audit":
            return get_code_audit_tools()
        return get_category_tools(category)

    async def route(self, objective: str, target: str = "") -> tuple[str, list[dict]]:
        """Classify the objective and return both category and tool schemas."""
        category, _ = await self.classify(objective, target)
        tools = self.get_tools(category)
        return category, tools
