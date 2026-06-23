"""Natural-language chat mode.

Chat mode is the most guided entry point: it asks the user for an objective,
pulls relevant CVE context, asks the LLM to shape a structured goal, shows that
goal for confirmation, and then launches the matching agent loop.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

import requests
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.rule import Rule
from rich import box

from openmythos.agent.goal import GoalConfig, validate_goal
from openmythos.agent.loop import AgentLoop, CodeAuditLoop
from openmythos.agent.memory import SessionMemory
from openmythos.config import AppConfig
from openmythos.llm.client import LLMClient
from openmythos.llm.prompts import (
    GOAL_GEN_SYSTEM,
    GOAL_GEN_USER_TMPL,
)
from openmythos.memory.rag import RAGStore
from openmythos.tools.executor import ToolExecutor
from openmythos.tools.router import ToolRouter
from openmythos.ui.panels import (
    cve_table,
    goal_panel,
    error_panel,
)
from openmythos.ui.theme import (
    NEON_GREEN,
    NEON_CYAN,
    NEON_AMBER,
    DIM_GREY,
)


class ChatMode:
    """Interactive natural-language workflow for starting an operation."""

    def __init__(self, cfg: AppConfig, console: Console) -> None:
        """Create mode-level dependencies shared across the chat run."""
        self.cfg = cfg
        self.console = console
        self.llm = LLMClient(cfg)
        self.router = ToolRouter(self.llm, console)
        self.rag = RAGStore()

    async def run(self) -> None:
        """Collect a user objective, build a goal, and run the selected loop."""
        self.console.print(
            Rule(
                title=f"[bold {NEON_GREEN}] CHAT MODE - GOAL TO TOOLCHAIN [/]",
                style=f"dim {NEON_GREEN}",
            )
        )
        self.console.print()
        self.console.print(
            f"[{DIM_GREY}]Give OpenMythos a target and a clear outcome. "
            f"It will pull CVE context, draft the goal, and wait for your sign-off.[/]\n"
        )

        description = self._prompt_description()
        if not description:
            return

        cves = await self._search_and_display_cves(description)

        cve_summary = self._format_cve_summary(cves)
        if cves:
            use_cves = Confirm.ask(
                f"[bold {NEON_CYAN}]Include these CVEs in the attack context?[/]",
                default=True,
            )
            if not use_cves:
                cves = []

        self.console.print(
            f"\n[{DIM_GREY}]Reading the objective and shaping the first plan...[/]"
        )
        category, reason = await self.router.classify(description)

        goal = await self._generate_goal(description, cve_summary, category, cves)
        if goal is None:
            return

        self.console.print("\n")
        self.console.print(goal_panel(goal.to_dict()))

        confirmed = Confirm.ask(
            f"\n[bold {NEON_GREEN}]Use this goal and start the run?[/]",
            default=True,
        )
        if not confirmed:
            self.console.print(f"[{DIM_GREY}]Operation cancelled.[/]")
            return

        session_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
        goal.session_id = session_id
        goal.mode = "chat"

        output_dir = self.cfg.output_path
        output_dir.mkdir(parents=True, exist_ok=True)

        memory = SessionMemory(session_id, output_dir)
        executor = ToolExecutor(self.console)

        if category == "code_audit":
            await self._run_code_audit(goal, memory, executor)
        else:
            tools = self.router.get_tools(category)
            agent = AgentLoop(
                self.llm, executor, memory, self.console,
                rag=self.rag,
                max_iterations=self.cfg.max_loop_iterations,
            )
            self.console.print(
                f"\n[bold {NEON_GREEN}] RUN STARTED - {len(tools)-2} tools loaded[/]\n"
            )
            await agent.run(goal, tools)

        saved = memory.save(goal.to_dict())
        self.console.print(
            f"\n[{DIM_GREY}]Session saved -> [link={saved}]{saved}[/link][/]"
        )

    async def _run_code_audit(
        self,
        goal: GoalConfig,
        memory: SessionMemory,
        executor: ToolExecutor,
    ) -> None:
        """Resolve the target repository/path and run code-audit mode."""
        self.console.print(
            f"\n[bold {NEON_CYAN}] CODE AUDIT MODE[/]\n"
        )
        path = Prompt.ask(
            f"[bold {NEON_CYAN}]Enter folder path or GitHub URL[/]"
        )
        resolved = await self._resolve_audit_path(path, executor)
        if not resolved:
            return

        from openmythos.tools.registry import get_code_audit_tools
        tools = get_code_audit_tools()
        agent = CodeAuditLoop(
            self.llm, executor, memory, self.console,
            rag=self.rag,
            max_iterations=self.cfg.max_loop_iterations,
        )
        goal.target = resolved
        self.console.print(
            f"\n[bold {NEON_GREEN}] AUDIT STARTED - analysing: {resolved}[/]\n"
        )
        await agent.run_audit(resolved, goal, tools)

    async def _resolve_audit_path(self, path: str, executor: ToolExecutor) -> Optional[str]:
        """Return a local path for either an existing folder or GitHub URL."""
        if path.startswith("https://github.com") or path.startswith("git@github.com"):
            repo_name = path.rstrip("/").split("/")[-1].removesuffix(".git")
            clone_dir = str(self.cfg.output_path / "repos" / repo_name)
            self.console.print(
                f"[{DIM_GREY}]Cloning {path} -> {clone_dir}[/]"
            )
            _, ok = await executor._run_bash(
                f"git clone --depth=1 {path} {clone_dir}", timeout=120
            )
            if not ok:
                self.console.print(error_panel(f"Failed to clone {path}"))
                return None
            return clone_dir

        p = Path(path).expanduser().resolve()
        if not p.exists():
            self.console.print(error_panel(f"Path does not exist: {path}"))
            return None
        return str(p)

    async def _search_and_display_cves(self, description: str) -> list[dict]:
        """Extract keywords, query NVD, and render any matching CVEs."""
        self.console.print(
            f"\n[{DIM_GREY}]Searching NVD for relevant CVEs...[/]"
        )
        keywords = await self._extract_cve_keywords(description)
        if not keywords:
            self.console.print(f"[{DIM_GREY}]No useful CVE keywords found; skipping NVD search.[/]\n")
            return []

        cves = await self._nvd_search(keywords)
        if not cves:
            self.console.print(f"[{DIM_GREY}]No CVEs found for: {keywords}[/]\n")
            return []

        self.console.print(cve_table(cves))
        return cves

    async def _extract_cve_keywords(self, description: str) -> str:
        """Ask the model for concise NVD search keywords."""
        resp = await self.llm.complete(
            f"Extract 2-4 concise CVE search keywords from this pentest description. "
            f"Return ONLY the keywords, space-separated, no explanation.\n\n{description}"
        )
        return resp.strip()

    async def _nvd_search(self, keywords: str) -> list[dict]:
        """Query the NVD 2.0 API and normalize the fields shown in the UI."""
        try:
            params: dict = {
                "keywordSearch": keywords,
                "resultsPerPage": self.cfg.cve.results_per_page,
            }
            headers = {}
            if self.cfg.cve.nvd_api_key:
                headers["apiKey"] = self.cfg.cve.nvd_api_key

            loop = asyncio.get_event_loop()
            resp = await loop.run_in_executor(
                None,
                lambda: requests.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params=params,
                    headers=headers,
                    timeout=20,
                ),
            )
            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            results = []
            for item in vulns:
                cve_item = item.get("cve", {})
                cve_id = cve_item.get("id", "")
                desc = ""
                for d in cve_item.get("descriptions", []):
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break
                pub = cve_item.get("published", "")

                score = None
                sev = "UNKNOWN"
                metrics = cve_item.get("metrics", {})
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    mlist = metrics.get(key, [])
                    if mlist:
                        cvss = mlist[0].get("cvssData", {})
                        score = cvss.get("baseScore")
                        sev = cvss.get("baseSeverity", "UNKNOWN")
                        break

                results.append({
                    "id": cve_id,
                    "description": desc,
                    "cvss_score": score,
                    "severity": sev,
                    "published": pub,
                })
            return results

        except Exception as exc:
            self.console.print(
                f"[{DIM_GREY}]CVE search error: {exc}[/]"
            )
            return []

    def _format_cve_summary(self, cves: list[dict]) -> str:
        """Create a compact CVE context block for goal generation."""
        if not cves:
            return "No CVEs found."
        lines = []
        for c in cves[:5]:
            lines.append(
                f" {c['id']} (CVSS {c.get('cvss_score','?')}, {c.get('severity','?')}): "
                f"{c.get('description','')[:120]}"
            )
        return "\n".join(lines)

    async def _generate_goal(
        self,
        description: str,
        cve_summary: str,
        category: str,
        cves: list[dict],
    ) -> Optional[GoalConfig]:
        """Ask the LLM to convert the user's text into ``GoalConfig``."""
        try:
            prompt = GOAL_GEN_USER_TMPL.format(
                description=description,
                cve_summary=cve_summary,
                category=category,
            )
            messages = [
                {"role": "system", "content": GOAL_GEN_SYSTEM},
                {"role": "user", "content": prompt},
            ]
            resp = await self.llm.chat(messages)
            data = self._parse_json(resp.content)
            if not data:
                raise ValueError("LLM returned no parseable JSON")
            data["cve_context"] = cves
            data["attack_category"] = category
            goal = GoalConfig.from_dict(data)

            errs = validate_goal(goal)
            if errs:
                self.console.print(error_panel(f"Goal validation errors: {'; '.join(errs)}"))

            if not goal.target:
                goal.target = Prompt.ask(
                    f"[bold {NEON_CYAN}]Enter target (IP / domain / path)[/]"
                )
            return goal

        except Exception as exc:
            self.console.print(error_panel(f"Goal generation failed: {exc}"))

        return self._manual_goal(category, cves)

    def _manual_goal(self, category: str, cves: list[dict]) -> Optional[GoalConfig]:
        """Fallback path when LLM goal generation fails or returns bad JSON."""
        self.console.print(
            f"\n[{NEON_AMBER}]Manual goal entry:[/]"
        )
        target = Prompt.ask(f"[bold {NEON_CYAN}]Target[/]")
        objective = Prompt.ask(f"[bold {NEON_CYAN}]Objective[/]")
        if not target or not objective:
            return None
        return GoalConfig(
            target=target,
            objective=objective,
            attack_category=category,
            cve_context=cves,
        )

    def _prompt_description(self) -> str:
        """Prompt for the initial natural-language objective."""
        self.console.print(
            Panel(
                f"[{DIM_GREY}]Examples:\n"
                f" - Pentest Apache 2.4.49 web server at 192.168.1.10\n"
                f" - Find SQLi vulnerabilities on shop.example.com login page\n"
                f" - Audit /home/user/myapp for security issues\n"
                f" - OSINT on john.doe@company.com[/]",
                title=f"[bold {NEON_CYAN}]OPENMYTHOS - Chat Mode[/]",
                border_style=NEON_CYAN,
                box=box.MINIMAL,
            )
        )
        return Prompt.ask(f"[bold {NEON_GREEN}]Your objective[/]").strip()

    @staticmethod
    def _parse_json(text: str) -> dict:
        """Parse raw or fenced JSON returned by a model."""
        text = text.strip()
        if "```" in text:
            for block in text.split("```"):
                block = block.strip()
                if block.startswith("json"):
                    block = block[4:].strip()
                try:
                    return json.loads(block)
                except Exception:
                    pass
        try:
            return json.loads(text)
        except Exception:
            return {}
