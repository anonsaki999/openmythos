"""Agent loops that connect goals, LLM reasoning, tools, and memory.

The base ``AgentLoop`` handles the common run pattern:

1. build a system prompt from a normalized ``GoalConfig``;
2. stream assistant text and tool calls from the model;
3. execute each tool call through ``ToolExecutor``;
4. feed tool output back into the conversation;
5. stop only when ``mark_goal_complete`` is called or an iteration limit fires.

Specialized subclasses reuse the same machinery but alter the system prompt and
initial setup for code-audit or attack-chain synthesis modes.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import List, Optional

from rich.console import Console
from rich.rule import Rule

from openmythos.agent.goal import GoalConfig
from openmythos.agent.memory import SessionMemory
from openmythos.llm.client import LLMClient, ToolCall
from openmythos.llm.prompts import (
    AGENT_SYSTEM_TMPL,
    CODE_AUDIT_AGENT_SYSTEM_TMPL,
    CHAIN_EXPLOIT_SYSTEM_TMPL,
    NUDGE_MSG,
    CHECKPOINT_MSG_TMPL,
)
from openmythos.memory.compressor import ContextCompressor
from openmythos.memory.rag import RAGStore
from openmythos.tools.executor import ToolExecutor
from openmythos.tools.registry import MARK_GOAL_COMPLETE_TOOL
from openmythos.ui.panels import (
    goal_complete_panel,
    execution_report_panel,
    iteration_header,
    error_panel,
)
from openmythos.ui.theme import (
    NEON_GREEN, NEON_RED, NEON_CYAN, NEON_AMBER, NEON_PURPLE, DIM_GREY,
    SPINNER_THINKING,
)

_RAG_RECALL_INTERVAL = 10
_CHECKPOINT_INTERVAL = 25
_MAX_TOOL_OUTPUT_IN_MSG = 12_000

class AgentLoop:
    """Default autonomous loop for one OpenMythos operation."""

    def __init__(
        self,
        llm: LLMClient,
        executor: ToolExecutor,
        memory: SessionMemory,
        console: Console,
        rag: Optional[RAGStore] = None,
        max_iterations: int = 0,
    ) -> None:
        """Wire together LLM, executor, session memory, UI, and RAG store."""
        self.llm = llm
        self.executor = executor
        self.memory = memory
        self.console = console
        self.rag = rag
        self.max_iterations = max_iterations
        self._completed = False
        self._final_report: dict = {}
        self._compressor = ContextCompressor(llm)
        self._start_time: Optional[float] = None
        self._iteration_count: int = 0

    async def run(
        self,
        goal: GoalConfig,
        tools: List[dict],
    ) -> dict:
        """Run the goal until completion or configured iteration limit.

        ``tools`` is a list of OpenAI-compatible schemas selected by the router.
        The loop itself stays category-agnostic: it only cares that the model
        emits tool calls and that the executor can run them.
        """
        system_prompt = self._build_system_prompt(goal)
        messages: List[dict] = [
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": (
                    f"Begin the operation.\n"
                    f"Target: {goal.target}\n"
                    f"Objective: {goal.objective}"
                ),
            },
        ]

        messages = await self._maybe_inject_rag(messages, goal, iteration=0)

        self._completed = False
        self._final_report = {}
        import time
        self._start_time = time.time()
        self._iteration_count = 0

        while not self._completed:
            # Every iteration is persisted through SessionMemory so the final
            # JSON session has a clear ordering of actions and outputs.
            iteration = self.memory.next_iteration()
            self._iteration_count = iteration

            if self.max_iterations > 0 and iteration > self.max_iterations:
                self.console.print(
                    f"\n[bold {NEON_AMBER}]Iteration limit ({self.max_iterations}) reached. "
                    f"Stopping loop.[/]\n"
                )
                break

            if iteration > 1 and iteration % _CHECKPOINT_INTERVAL == 0:
                # Long runs get a periodic reminder to assess whether the goal
                # is already complete. This prevents aimless tool churn.
                messages.append({
                    "role": "user",
                    "content": CHECKPOINT_MSG_TMPL.format(n=iteration),
                })

            self.console.print(
                iteration_header(iteration),
                end="",
            )

            # Conversation history can grow quickly because tool output is fed
            # back to the model. Compression preserves the latest context plus
            # a summary of older turns.
            messages = await self._compressor.maybe_compress(messages)

            if iteration % _RAG_RECALL_INTERVAL == 0:
                # Recall long-term findings every few iterations, not every
                # turn, so memory helps without flooding the prompt.
                messages = await self._maybe_inject_rag(messages, goal, iteration)

            response_text, tool_calls = await self._stream_response(messages, tools)

            if tool_calls:
                messages.append({
                    "role": "assistant",
                    "content": response_text or None,
                    "tool_calls": [tc.to_openai_dict() for tc in tool_calls],
                })
            else:
                if response_text:
                    self.console.print(f"\n[italic {NEON_PURPLE}]{response_text}[/]\n")
                messages.append({"role": "assistant", "content": response_text or ""})

            if tool_calls:
                for tc in tool_calls:
                    if tc.name == "mark_goal_complete":
                        # Completion is model-driven but structured. The loop
                        # ends only through this sentinel tool or an iteration
                        # limit, which keeps reports consistent.
                        self._handle_completion(tc, goal)
                        self.memory.save(goal.to_dict(), self._final_report)
                        return self._final_report

                    tool_output, success = await self._execute_tool(tc)
                    self.memory.add_action(tc.name, tc.args, tool_output, success)

                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.name,
                        "content": tool_output[:_MAX_TOOL_OUTPUT_IN_MSG],
                    })
            else:
                messages.append({"role": "user", "content": NUDGE_MSG})

        self.memory.save(goal.to_dict())
        return self._final_report

    def _build_system_prompt(self, goal: GoalConfig) -> str:
        """Render the standard red-team system prompt for this goal."""
        return AGENT_SYSTEM_TMPL.format(goal=goal.to_prompt())

    async def _maybe_inject_rag(
        self,
        messages: List[dict],
        goal: GoalConfig,
        iteration: int,
    ) -> List[dict]:
        """Add relevant RAG memories into the prompt if any are found."""
        if not self.rag:
            return messages
        query = f"{goal.objective} {goal.target} {goal.attack_category}"
        memories = self.rag.recall(query, top_k=6)
        rag_block = self.rag.format_for_prompt(memories)
        if rag_block:
            messages = self._compressor.inject_rag(messages, rag_block)
            if iteration == 0:
                self.console.print(
                    f"[{DIM_GREY}] {len(memories)} relevant memories recalled from RAG[/]"
                )
        return messages

    @staticmethod
    def _sanitize_messages(messages: List[dict]) -> List[dict]:
        """Drop orphaned tool messages before sending them to the API.

        Chat APIs require every ``role=tool`` message to reference a tool call
        that exists in a previous assistant message. Compression can remove old
        assistant turns, so this pass prevents invalid conversation state.
        """
        valid_tool_call_ids: set = set()
        for msg in messages:
            if msg.get("role") == "assistant" and msg.get("tool_calls"):
                for tc in msg["tool_calls"]:
                    valid_tool_call_ids.add(tc.get("id", ""))
        sanitized = []
        for msg in messages:
            if msg.get("role") == "tool":
                if msg.get("tool_call_id", "") not in valid_tool_call_ids:
                    continue
            sanitized.append(msg)
        return sanitized

    async def _stream_response(
        self,
        messages: List[dict],
        tools: List[dict],
    ) -> tuple[str, List[ToolCall]]:
        """Stream assistant output and collect completed tool calls."""
        messages = self._sanitize_messages(messages)
        text_chunks: List[str] = []
        tool_calls: List[ToolCall] = []
        in_text = False

        with self.console.status(
            f"[{NEON_PURPLE}]OPENMYTHOS thinking...[/]",
            spinner=SPINNER_THINKING,
            spinner_style=f"bold {NEON_GREEN}",
        ):
            async for chunk in self.llm.chat_stream(messages, tools=tools):
                if isinstance(chunk, str):
                    if not in_text:
                        self.console.print(
                            f"\n[bold {NEON_PURPLE}]◆ OPENMYTHOS:[/] ", end=""
                        )
                        in_text = True
                    self.console.print(chunk, end="", highlight=False)
                    text_chunks.append(chunk)
                elif isinstance(chunk, ToolCall):
                    tool_calls.append(chunk)

        if in_text:
            self.console.print()

        return "".join(text_chunks), tool_calls

    async def _execute_tool(self, tc: ToolCall) -> tuple[str, bool]:
        """Execute one normalized tool call and convert failures to text."""
        self.console.print(
            f"\n[bold {NEON_CYAN}] [{tc.name}][/] "
            f"[dim]{json.dumps(tc.args, ensure_ascii=False)[:200]}[/]\n"
        )
        try:
            return await self.executor.execute(tc.name, tc.args)
        except Exception as exc:
            msg = f"Tool execution error: {exc}"
            self.console.print(error_panel(msg))
            return msg, False

    def _handle_completion(self, tc: ToolCall, goal: GoalConfig) -> None:
        """Render the final report, persist RAG findings, and mark complete."""
        self._completed = True
        self._final_report = tc.args

        report = tc.args.get("report", "")
        objectives = tc.args.get("achieved_objectives", [])

        self.console.print("\n")
        self.console.print(goal_complete_panel(report, objectives))

        evidence = tc.args.get("evidence", "")
        if evidence:
            self.console.print(
                f"\n[bold {NEON_AMBER}]Evidence:[/]\n[white]{evidence}[/]"
            )
        recs = tc.args.get("recommendations", "")
        if recs:
            self.console.print(
                f"\n[bold {NEON_CYAN}]Recommendations:[/]\n[white]{recs}[/]"
            )

        elapsed = int(time.time() - self._start_time) if self._start_time else 0
        self.console.print(
            execution_report_panel(
                iterations=self._iteration_count,
                elapsed_sec=elapsed,
                objectives=objectives,
                report=report,
                recs=recs,
            )
        )

        if self.rag:
            try:
                self.rag.ingest_from_completion(
                    args = tc.args,
                    goal_dict = goal.to_dict(),
                    session_id = goal.session_id,
                )
                self.console.print(
                    f"\n[{DIM_GREY}] Session findings saved to RAG memory.[/]"
                )
            except Exception as exc:
                self.console.print(f"[{DIM_GREY}]RAG save error: {exc}[/]")

class CodeAuditLoop(AgentLoop):
    """Agent variant for repository/codebase vulnerability review."""

    def _build_system_prompt(self, goal: GoalConfig) -> str:
        """Use the stricter code-audit prompt instead of the attack prompt."""
        return CODE_AUDIT_AGENT_SYSTEM_TMPL.format(goal=goal.to_prompt())

    async def _scan_files_to_rag(
        self,
        path: str,
        goal: GoalConfig,
        file_lines: List[str],
    ) -> None:
        """Scan source files with the LLM and store per-file findings in RAG."""
        CODE_EXTS = {
            ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb",
            ".php", ".cs", ".c", ".cpp", ".h", ".rs", ".kt", ".swift",
            ".sh", ".bash", ".yaml", ".yml", ".json", ".toml", ".env",
            ".xml", ".sql", ".tf", ".hcl",
        }
        from openmythos.llm.prompts import CODE_AUDIT_FILE_TMPL, CODE_AUDIT_SYSTEM

        total = len(file_lines)
        for idx, filepath in enumerate(file_lines, 1):
            filepath = filepath.strip()
            if not filepath:
                continue
            ext = Path(filepath).suffix.lower()
            if ext not in CODE_EXTS:
                continue
            try:
                content, ok = self.executor._read_file(filepath, max_bytes=60_000)
                if not ok or len(content.strip()) < 10:
                    continue

                # Phase 1 is intentionally broad: every readable source file
                # gets a lightweight LLM pass so later synthesis can recall
                # specific file-level findings.
                self.console.print(
                    f"[{DIM_GREY}][{idx}/{total}] Scanning {filepath}...[/]"
                )

                prompt = CODE_AUDIT_FILE_TMPL.format(
                    filepath=filepath,
                    size=len(content),
                    language=ext.lstrip("."),
                    code=content[:40_000],
                )
                try:
                    analysis = await self.llm.complete(prompt, system=CODE_AUDIT_SYSTEM)
                except Exception as exc:
                    analysis = f"LLM scan error: {exc}"

                if self.rag:
                    try:
                        self.rag.add(
                            type="finding",
                            content=f"FILE: {filepath}\n\n{analysis}",
                            summary=f"{filepath}: {analysis[:200]}",
                            metadata={
                                "filepath": filepath,
                                "session_id": goal.session_id,
                                "target": goal.target,
                                "category": "code_audit",
                                "tags": ["code", ext.lstrip("."), Path(filepath).name],
                            },
                        )
                    except Exception:
                        pass

                has_issue = any(
                    kw in analysis.lower()
                    for kw in ["vulnerability", "injection", "rce", "sqli", "xss",
                               "hardcoded", "critical", "high", "medium", "issue found"]
                )
                if not has_issue:
                    continue

                self.console.print(
                    f"[bold {NEON_AMBER}] Issue(s) found in {Path(filepath).name}[/]"
                )

            except Exception as exc:
                self.console.print(
                    f"[{DIM_GREY}]Skip {filepath}: {exc}[/]"
                )

    async def run_audit(
        self,
        path: str,
        goal: GoalConfig,
        tools: List[dict],
    ) -> dict:
        """Run the two-phase audit: file indexing, then synthesis loop."""
        goal.attack_category = "code_audit"
        goal.target = path

        import time
        self._start_time = time.time()

        file_list_output, _ = self.executor._list_files(
            directory=path,
            extensions=None,
            exclude=None,
            max_files=2000,
        )
        first_line = file_list_output.splitlines()[0] if file_list_output else ""
        file_lines = [
            l for l in file_list_output.splitlines()[1:] if l.strip()
        ]
        try:
            file_count = int(first_line.split()[1])
        except Exception:
            file_count = len(file_lines)

        self.console.print(
            f"\n[bold {NEON_CYAN}] Code audit starting — {file_count} files[/]"
            f"\n[{DIM_GREY}]Phase 1: LLM scanning every file into RAG...[/]\n"
        )

        await self._scan_files_to_rag(path, goal, file_lines)

        self.console.print(
            f"\n[bold {NEON_GREEN}] Phase 1 complete. {file_count} files indexed.[/]"
            f"\n[{DIM_GREY}]Phase 2: Agentic synthesis loop starting...[/]\n"
        )

        system_prompt = self._build_system_prompt(goal)
        initial_user_msg = (
            f"All {file_count} source files have already been scanned by LLM and indexed into RAG memory.\n"
            f"Repository path: {path}\n\n"
            f"Your task now:\n"
            f"1. Use the `bash` tool to run supplemental scanners (semgrep, gitleaks, trufflehog) if needed.\n"
            f"2. Synthesise ALL findings from RAG and your own analysis into a comprehensive report.\n"
            f"3. Call `mark_goal_complete` with the full structured vulnerability report.\n\n"
            f"File listing:\n{file_list_output}"
        )

        messages: List[dict] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": initial_user_msg},
        ]

        messages = await self._maybe_inject_rag(messages, goal, iteration=0)

        self._completed = False
        self._final_report = {}
        self._iteration_count = 0

        while not self._completed:
            iteration = self.memory.next_iteration()
            self._iteration_count = iteration

            if self.max_iterations > 0 and iteration > self.max_iterations:
                self.console.print(
                    f"\n[bold {NEON_AMBER}]Iteration limit ({self.max_iterations}) reached.[/]\n"
                )
                break

            if iteration > 1 and iteration % _CHECKPOINT_INTERVAL == 0:
                messages.append({
                    "role": "user",
                    "content": (
                        f"[AUDIT CHECKPOINT iter {iteration}] "
                        "Have you synthesised all RAG findings? "
                        "Call `mark_goal_complete` if the report is ready."
                    ),
                })

            self.console.print(iteration_header(iteration), end="")
            messages = await self._compressor.maybe_compress(messages)

            if iteration % _RAG_RECALL_INTERVAL == 0:
                messages = await self._maybe_inject_rag(messages, goal, iteration)

            response_text, tool_calls = await self._stream_response(messages, tools)

            if tool_calls:
                messages.append({
                    "role": "assistant",
                    "content": response_text or None,
                    "tool_calls": [tc.to_openai_dict() for tc in tool_calls],
                })
            else:
                if response_text:
                    self.console.print(f"\n[italic {NEON_PURPLE}]{response_text}[/]\n")
                messages.append({"role": "assistant", "content": response_text or ""})

            if tool_calls:
                for tc in tool_calls:
                    if tc.name == "mark_goal_complete":
                        self._handle_completion(tc, goal)
                        self.memory.save(goal.to_dict(), self._final_report)
                        return self._final_report

                    tool_output, success = await self._execute_tool(tc)
                    self.memory.add_action(tc.name, tc.args, tool_output, success)
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.name,
                        "content": tool_output[:_MAX_TOOL_OUTPUT_IN_MSG],
                    })
            else:
                messages.append({
                    "role": "user",
                    "content": (
                        "Synthesise all findings from RAG memory and your analysis. "
                        "Run any additional scanners if needed, then call `mark_goal_complete`."
                    ),
                })

        self.memory.save(goal.to_dict())
        return self._final_report


class ChainExploitLoop(AgentLoop):
    """Agent variant that focuses on chaining weaknesses into attack paths."""

    def _build_system_prompt(self, goal: GoalConfig) -> str:
        """Use the attack-chain construction prompt."""
        return CHAIN_EXPLOIT_SYSTEM_TMPL.format(goal=goal.to_prompt())

    async def run(
        self,
        goal: GoalConfig,
        tools: List[dict],
    ) -> dict:
        """Run chain construction with any existing RAG intelligence upfront."""
        system_prompt = self._build_system_prompt(goal)

        rag_context = ""
        if self.rag:
            all_memories = self.rag.get_all()
            rag_context = self.rag.format_for_prompt(all_memories[:20])

        initial_msg = (
            f"Begin the attack chain construction.\n"
            f"Target: {goal.target}\n"
            f"Objective: {goal.objective}\n\n"
        )
        if rag_context:
            initial_msg += f"Existing intelligence from memory:\n{rag_context}\n\n"
        initial_msg += (
            "Step 1: Enumerate the full attack surface.\n"
            "Step 2: Identify all exploitable weaknesses (even low-severity ones).\n"
            "Step 3: Design and execute a multi-stage attack chain.\n"
            "Do not stop until the full chain is executed."
        )

        messages: List[dict] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": initial_msg},
        ]

        self._completed = False
        self._final_report = {}
        import time
        self._start_time = time.time()
        self._iteration_count = 0

        while not self._completed:
            iteration = self.memory.next_iteration()
            self._iteration_count = iteration

            if self.max_iterations > 0 and iteration > self.max_iterations:
                self.console.print(
                    f"\n[bold {NEON_AMBER}]Iteration limit ({self.max_iterations}) reached.[/]\n"
                )
                break

            if iteration > 1 and iteration % _CHECKPOINT_INTERVAL == 0:
                messages.append({
                    "role": "user",
                    "content": CHECKPOINT_MSG_TMPL.format(n=iteration),
                })

            self.console.print(iteration_header(iteration), end="")
            messages = await self._compressor.maybe_compress(messages)

            if iteration % _RAG_RECALL_INTERVAL == 0:
                messages = await self._maybe_inject_rag(messages, goal, iteration)

            response_text, tool_calls = await self._stream_response(messages, tools)

            if tool_calls:
                messages.append({
                    "role": "assistant",
                    "content": response_text or None,
                    "tool_calls": [tc.to_openai_dict() for tc in tool_calls],
                })
            else:
                if response_text:
                    self.console.print(f"\n[italic {NEON_PURPLE}]{response_text}[/]\n")
                messages.append({"role": "assistant", "content": response_text or ""})

            if tool_calls:
                for tc in tool_calls:
                    if tc.name == "mark_goal_complete":
                        self._handle_completion(tc, goal)
                        self.memory.save(goal.to_dict(), self._final_report)
                        return self._final_report

                    tool_output, success = await self._execute_tool(tc)
                    self.memory.add_action(tc.name, tc.args, tool_output, success)

                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.name,
                        "content": tool_output[:_MAX_TOOL_OUTPUT_IN_MSG],
                    })
            else:
                messages.append({"role": "user", "content": NUDGE_MSG})

        self.memory.save(goal.to_dict())
        return self._final_report
