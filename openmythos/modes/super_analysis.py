"""Multi-phase codebase analysis and attack-chain report generation."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from pathlib import Path
from typing import List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.rule import Rule
from rich import box

from openmythos.config import AppConfig
from openmythos.llm.client import LLMClient
from openmythos.llm.prompts import (
    CODE_AUDIT_FILE_TMPL,
    CODE_AUDIT_SYSTEM,
    KG_RELATION_SYSTEM,
    KG_RELATION_USER_TMPL,
    CHAIN_SYNTHESIS_SYSTEM,
    CHAIN_SYNTHESIS_USER_TMPL,
    CHAIN_MARKDOWN_SYSTEM,
    CHAIN_MARKDOWN_USER_TMPL,
    SUPER_ANALYSIS_SUMMARY_TMPL,
)
from openmythos.memory.knowledge_graph import KnowledgeGraph, VulnNode, VulnEdge
from openmythos.memory.rag import RAGStore
from openmythos.tools.executor import ToolExecutor
from openmythos.ui.theme import (
    NEON_GREEN, NEON_CYAN, NEON_AMBER, NEON_PURPLE, NEON_RED, DIM_GREY,
)

CODE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb",
    ".php", ".cs", ".c", ".cpp", ".h", ".rs", ".kt", ".swift",
    ".sh", ".bash", ".yaml", ".yml", ".json", ".toml", ".env",
    ".xml", ".sql", ".tf", ".hcl", ".lua", ".pl", ".r",
}

_MAX_FILE_BYTES = 60_000
_LLM_CODE_TRUNCATE = 40_000


def _phase_rule(console: Console, n: int, title: str) -> None:
    """Print a consistent phase separator for Super Analysis output."""
    console.print()
    console.print(
        Rule(
            title=f"[bold {NEON_GREEN}] PHASE {n}: {title} [/]",
            style=f"bold {NEON_GREEN}",
        )
    )
    console.print()


def _parse_json_response(text: str) -> object:
    """Parse JSON from either raw text or a fenced Markdown block."""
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
        return None


class SuperAnalysis:
    """Orchestrates repository scan, graph construction, and report export."""

    def __init__(
        self,
        cfg: AppConfig,
        console: Console,
        repo_path: str,
        language: str = "English",
        max_chains: int = 20,
    ) -> None:
        """Prepare shared state and output directories for one analysis run."""
        self.cfg = cfg
        self.console = console
        self.repo_path = repo_path
        self.language = language
        self.max_chains = max_chains

        self.llm = LLMClient(cfg)
        self.executor = ToolExecutor(console)
        self.rag = RAGStore()
        self.session_id = datetime.now_str()
        self.kg = KnowledgeGraph(session_id=self.session_id)
        self.kg.clear()

        self._vuln_nodes: List[VulnNode] = []
        self._chains: List[dict] = []
        self._output_dir = cfg.output_path / "super_analysis" / self.session_id
        self._output_dir.mkdir(parents=True, exist_ok=True)

    async def run(self) -> None:
        """Run all Super Analysis phases in order."""
        start = time.time()
        self.console.print(
            Panel(
                f"[bold {NEON_GREEN}]SUPER ANALYSIS[/]\n"
                f"[{DIM_GREY}]Target: {self.repo_path}[/]\n"
                f"[{DIM_GREY}]Output: {self._output_dir}[/]",
                border_style=NEON_GREEN,
                box=box.DOUBLE_EDGE,
                padding=(1, 3),
            )
        )

        file_lines = await self._phase1_scan()
        await self._phase2_kg_construction()
        await self._phase3_chain_synthesis()
        await self._phase4_export()

        elapsed = int(time.time() - start)
        await self._write_summary(file_lines, elapsed)

    async def _phase1_scan(self) -> List[str]:
        """Phase 1: enumerate source files and index LLM file scans into RAG."""
        _phase_rule(self.console, 1, "RAG INDEXING + LLM FILE SCAN")

        file_list_output, _ = self.executor._list_files(
            directory=self.repo_path,
            extensions=None,
            exclude=None,
            max_files=3000,
        )
        first_line = file_list_output.splitlines()[0] if file_list_output else ""
        file_lines = [
            l.strip() for l in file_list_output.splitlines()[1:] if l.strip()
        ]
        source_files = [f for f in file_lines if Path(f).suffix.lower() in CODE_EXTS]

        self.console.print(
            f"[{NEON_CYAN}]Found {len(source_files)} source files to scan.[/]"
        )

        with Progress(
            SpinnerColumn(style=f"bold {NEON_GREEN}"),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(style=DIM_GREY, complete_style=NEON_GREEN),
            TaskProgressColumn(),
            console=self.console,
            transient=False,
        ) as progress:
            task = progress.add_task(
                f"[{NEON_GREEN}]Scanning files...[/]", total=len(source_files)
            )
            for filepath in source_files:
                progress.update(task, description=f"[{DIM_GREY}]Scanning {Path(filepath).name}[/]")
                await self._scan_one_file(filepath)
                progress.advance(task)

        self.console.print(
            f"\n[bold {NEON_GREEN}] Phase 1 complete.[/] "
            f"[{NEON_CYAN}]{len(self._vuln_nodes)} vulnerabilities found.[/] "
            f"[{DIM_GREY}]Indexed {len(source_files)} files into RAG.[/]"
        )
        return source_files

    async def _scan_one_file(self, filepath: str) -> None:
        """Analyze one source file and store its findings as RAG/KG records."""
        ext = Path(filepath).suffix.lower()
        try:
            content, ok = self.executor._read_file(filepath, max_bytes=_MAX_FILE_BYTES)
            if not ok or len(content.strip()) < 20:
                return

            prompt = CODE_AUDIT_FILE_TMPL.format(
                filepath=filepath,
                size=len(content),
                language=ext.lstrip("."),
                code=content[:_LLM_CODE_TRUNCATE],
            )
            try:
                analysis = await self.llm.complete(prompt, system=CODE_AUDIT_SYSTEM)
            except Exception as exc:
                analysis = f"Scan error: {exc}"

            self.rag.add(
                type="finding",
                content=f"FILE: {filepath}\n\nCODE:\n{content[:8000]}\n\nANALYSIS:\n{analysis}",
                summary=f"{Path(filepath).name}: {analysis[:200]}",
                metadata={
                    "filepath": filepath,
                    "session_id": self.session_id,
                    "target": self.repo_path,
                    "category": "super_analysis",
                    "tags": ["super_analysis", ext.lstrip("."), Path(filepath).name],
                },
            )

            vuln_nodes = self._extract_vuln_nodes(filepath, analysis)
            for node in vuln_nodes:
                self.kg.add_node(node)
                self._vuln_nodes.append(node)

        except Exception:
            pass

    def _extract_vuln_nodes(self, filepath: str, analysis: str) -> List[VulnNode]:
        """Heuristically convert an LLM file analysis into graph nodes.

        The LLM's analysis is free-form text, so this function uses conservative
        keyword patterns to assign vulnerability type and severity. It is a
        bridge between natural-language findings and the structured KG.
        """
        nodes: List[VulnNode] = []
        if "no issues found" in analysis.lower() and "vulnerabilit" not in analysis.lower():
            return nodes

        sev_patterns = {
            "CRITICAL": r"(?i)\bcritical\b",
            "HIGH": r"(?i)\bhigh\b",
            "MEDIUM": r"(?i)\bmedium\b",
            "LOW": r"(?i)\blow\b",
        }

        type_patterns = [
            (r"(?i)(sql\s*inject\w*)", "SQL Injection"),
            (r"(?i)(command\s*inject\w*|os\s*inject\w*|rce|remote\s*code\s*exec\w*)", "Command Injection / RCE"),
            (r"(?i)(xss|cross.site\s*script\w*)", "XSS"),
            (r"(?i)(ssrf|server.side\s*request\w*)", "SSRF"),
            (r"(?i)(path\s*travers\w*|directory\s*travers\w*)", "Path Traversal"),
            (r"(?i)(idor|insecure\s*direct\s*object)", "IDOR"),
            (r"(?i)(auth\s*bypass|broken\s*auth\w*)", "Auth Bypass"),
            (r"(?i)(hardcoded?\s*(password|secret|key|credential|token))", "Hardcoded Secret"),
            (r"(?i)(insecure\s*deserializ\w*|pickle\s*load|yaml\.load)", "Insecure Deserialization"),
            (r"(?i)(privilege\s*escal\w*|privesc)", "Privilege Escalation"),
            (r"(?i)(xxe|xml\s*inject\w*)", "XXE"),
            (r"(?i)(csrf|cross.site\s*request\s*forg\w*)", "CSRF"),
            (r"(?i)(open\s*redirect)", "Open Redirect"),
            (r"(?i)(weak\s*crypt\w*|md5|sha1\s*password)", "Weak Cryptography"),
            (r"(?i)(race\s*condition|toctou)", "Race Condition"),
            (r"(?i)(ssti|template\s*inject\w*)", "SSTI"),
            (r"(?i)(prototype\s*pollut\w*|mass\s*assign\w*)", "Mass Assignment"),
            (r"(?i)(eval\s*\(|exec\s*\(|system\s*\(|popen\s*\()", "Dangerous Function"),
            (r"(?i)(secret\s*in\s*(git|log|comment|env))", "Secret Exposure"),
        ]

        severity = "MEDIUM"
        for sev, pat in sev_patterns.items():
            if re.search(pat, analysis):
                severity = sev
                break

        found_types: set = set()
        for pat, label in type_patterns:
            if re.search(pat, analysis):
                found_types.add(label)

        if not found_types and len(analysis) > 100:
            found_types.add("Security Issue")

        for vuln_type in found_types:
            excerpt = analysis[:400].strip().replace("\n", " ")
            node = VulnNode(
                file=filepath,
                vuln_type=vuln_type,
                severity=severity,
                description=excerpt,
            )
            nodes.append(node)

        return nodes

    async def _phase2_kg_construction(self) -> None:
        """Phase 2: ask the LLM to mine relationships between vulnerability nodes."""
        _phase_rule(self.console, 2, "KNOWLEDGE GRAPH CONSTRUCTION")

        if len(self._vuln_nodes) < 2:
            self.console.print(
                f"[{DIM_GREY}]Fewer than 2 vulnerabilities found — skipping relationship mining.[/]"
            )
            return

        self.console.print(
            f"[{NEON_CYAN}]Mining relationships between {len(self._vuln_nodes)} vulnerabilities...[/]"
        )

        batch_size = 20
        batches = [
            self._vuln_nodes[i: i + batch_size]
            for i in range(0, len(self._vuln_nodes), batch_size)
        ]

        total_edges = 0
        for i, batch in enumerate(batches):
            self.console.print(
                f"[{DIM_GREY}]Batch {i+1}/{len(batches)}: {len(batch)} vulns...[/]"
            )
            vuln_text = "\n\n".join(
                f"ID: {n.id}\n{n.to_prompt_str()}" for n in batch
            )

            all_ids = {n.id[:8]: n.id for n in self._vuln_nodes}

            try:
                raw = await self.llm.complete(
                    KG_RELATION_USER_TMPL.format(vulns=vuln_text),
                    system=KG_RELATION_SYSTEM,
                )
                relations = _parse_json_response(raw)
                if not isinstance(relations, list):
                    continue

                for rel in relations:
                    from_short = rel.get("from_id", "")
                    to_short = rel.get("to_id", "")
                    from_id = all_ids.get(from_short)
                    to_id = all_ids.get(to_short)
                    if not from_id or not to_id or from_id == to_id:
                        continue
                    edge = VulnEdge(
                        from_id=from_id,
                        to_id=to_id,
                        rel_type=rel.get("rel_type", "enables"),
                        description=rel.get("description", ""),
                    )
                    self.kg.add_edge(edge)
                    total_edges += 1

            except Exception as exc:
                self.console.print(f"[{DIM_GREY}]KG batch error: {exc}[/]")

        self.console.print(
            f"\n[bold {NEON_GREEN}] Phase 2 complete.[/] "
            f"[{NEON_CYAN}]{total_edges} relationships extracted.[/] "
            f"[{DIM_GREY}]KG: {self.kg.node_count} nodes, {self.kg.edge_count} edges.[/]"
        )

    async def _phase3_chain_synthesis(self) -> None:
        """Phase 3: synthesize viable attack chains from the knowledge graph."""
        _phase_rule(self.console, 3, "ATTACK CHAIN SYNTHESIS")

        kg_str = self.kg.to_prompt_str(max_nodes=80)

        self.console.print(
            f"[{NEON_CYAN}]Synthesizing attack chains from KG...[/]"
        )

        try:
            raw = await self.llm.complete(
                CHAIN_SYNTHESIS_USER_TMPL.format(kg=kg_str),
                system=CHAIN_SYNTHESIS_SYSTEM,
            )
            chains = _parse_json_response(raw)
            if not isinstance(chains, list):
                self.console.print(f"[{NEON_AMBER}]Chain synthesis returned non-list response.[/]")
                chains = []
        except Exception as exc:
            self.console.print(f"[{NEON_RED}]Chain synthesis error: {exc}[/]")
            chains = []

        chains = chains[: self.max_chains]
        self._chains = chains

        self.console.print(
            f"\n[bold {NEON_GREEN}] Phase 3 complete.[/] "
            f"[{NEON_CYAN}]{len(chains)} attack chains synthesized.[/]"
        )

        sev_colors = {
            "CRITICAL": f"bold {NEON_RED}",
            "HIGH": f"bold {NEON_AMBER}",
            "MEDIUM": "yellow",
        }
        for c in chains:
            color = sev_colors.get(c.get("severity", ""), DIM_GREY)
            steps = len(c.get("steps", []))
            self.console.print(
                f"  [{color}]{c.get('severity','?')}[/]  "
                f"[{NEON_CYAN}]{c.get('title','Unnamed Chain')}[/]  "
                f"[{DIM_GREY}]{steps} steps  {c.get('difficulty','')}[/]"
            )

    async def _phase4_export(self) -> None:
        """Phase 4: export per-chain Markdown reports and KG JSON."""
        _phase_rule(self.console, 4, "MARKDOWN EXPORT")

        chains_dir = self._output_dir / "chains"
        chains_dir.mkdir(parents=True, exist_ok=True)

        node_map = {n.id[:8]: n for n in self.kg.all_nodes()}

        exported = 0
        for idx, chain in enumerate(self._chains, 1):
            chain_id = chain.get("chain_id") or f"chain_{idx:03d}"
            safe_id = re.sub(r"[^\w\-]", "_", chain_id)[:60]
            out_file = chains_dir / f"{idx:03d}_{safe_id}.md"

            step_ids = [
                s.get("node_id", "") for s in chain.get("steps", [])
            ]
            relevant_nodes = [
                node_map[sid] for sid in step_ids if sid in node_map
            ]
            if not relevant_nodes:
                relevant_nodes = list(node_map.values())[:10]

            vuln_details = "\n\n".join(
                f"ID: {n.id}\n{n.to_prompt_str()}\n"
                f"PoC: {n.poc}" if n.poc else n.to_prompt_str()
                for n in relevant_nodes
            )

            self.console.print(
                f"[{DIM_GREY}][{idx}/{len(self._chains)}] Generating: {out_file.name}...[/]"
            )

            try:
                markdown = await self.llm.complete(
                    CHAIN_MARKDOWN_USER_TMPL.format(
                        chain_json=json.dumps(chain, indent=2),
                        vuln_details=vuln_details,
                        target=self.repo_path,
                    ),
                    system=CHAIN_MARKDOWN_SYSTEM,
                )
                out_file.write_text(markdown, encoding="utf-8")
                exported += 1
                self.console.print(
                    f"  [{NEON_GREEN}] {out_file.name}[/]"
                )
            except Exception as exc:
                self.console.print(
                    f"  [{NEON_RED}] {chain_id}: {exc}[/]"
                )

        kg_export = self._output_dir / "knowledge_graph.json"
        kg_export.write_text(
            json.dumps(
                {
                    "nodes": [n.to_dict() for n in self.kg.all_nodes()],
                    "edges": [e.to_dict() for e in self.kg.all_edges()],
                },
                indent=2,
            )
        )

        self.console.print(
            f"\n[bold {NEON_GREEN}] Phase 4 complete.[/] "
            f"[{NEON_CYAN}]{exported} chain reports exported.[/]\n"
            f"[{DIM_GREY}]Output directory: {self._output_dir}[/]"
        )

    async def _write_summary(self, source_files: List[str], elapsed: int) -> None:
        """Phase 5: write executive summary and index files."""
        _phase_rule(self.console, 5, "EXECUTIVE SUMMARY")

        try:
            summary = await self.llm.complete(
                SUPER_ANALYSIS_SUMMARY_TMPL.format(
                    target=self.repo_path,
                    file_count=len(source_files),
                    vuln_count=len(self._vuln_nodes),
                    edge_count=self.kg.edge_count,
                    chain_count=len(self._chains),
                    language=self.language,
                )
            )
        except Exception:
            summary = "Summary generation failed."

        summary_file = self._output_dir / "executive_summary.md"
        mins = elapsed // 60
        secs = elapsed % 60
        header = (
            f"# Super Analysis — Executive Summary\n\n"
            f"**Target:** `{self.repo_path}`  \n"
            f"**Session:** `{self.session_id}`  \n"
            f"**Duration:** {mins}m {secs}s  \n"
            f"**Files Scanned:** {len(source_files)}  \n"
            f"**Vulnerabilities Found:** {len(self._vuln_nodes)}  \n"
            f"**KG Relationships:** {self.kg.edge_count}  \n"
            f"**Attack Chains:** {len(self._chains)}  \n\n"
            f"---\n\n"
        )
        summary_file.write_text(header + summary, encoding="utf-8")

        index_lines = [
            "# Super Analysis — Chain Index\n",
            f"**Target:** `{self.repo_path}`\n\n",
            "| # | Chain ID | Title | Severity | Steps | Difficulty |",
            "|---|----------|-------|----------|-------|------------|",
        ]
        for idx, c in enumerate(self._chains, 1):
            safe = re.sub(r"[^\w\-]", "_", c.get("chain_id", f"chain_{idx:03d}"))[:60]
            fname = f"chains/{idx:03d}_{safe}.md"
            index_lines.append(
                f"| {idx} | [{c.get('chain_id','')}]({fname}) "
                f"| {c.get('title','')} "
                f"| {c.get('severity','')} "
                f"| {len(c.get('steps',[]))} "
                f"| {c.get('difficulty','')} |"
            )
        index_file = self._output_dir / "index.md"
        index_file.write_text("\n".join(index_lines), encoding="utf-8")

        self.console.print(summary)
        self.console.print()
        self.console.print(
            Panel(
                f"[bold {NEON_GREEN}] Super Analysis Complete[/]\n\n"
                f"[{NEON_CYAN}]Output directory:[/] [{DIM_GREY}]{self._output_dir}[/]\n"
                f"[{NEON_CYAN}]Executive summary:[/] [{DIM_GREY}]{summary_file}[/]\n"
                f"[{NEON_CYAN}]Chain index:[/] [{DIM_GREY}]{index_file}[/]\n"
                f"[{NEON_CYAN}]Attack chains:[/] [{DIM_GREY}]{self._output_dir / 'chains'}[/]\n\n"
                f"[{DIM_GREY}]Duration: {mins}m {secs}s[/]",
                border_style=NEON_GREEN,
                box=box.DOUBLE_EDGE,
                padding=(1, 3),
            )
        )


class datetime:
    """Tiny namespace used to avoid colliding with imported datetime modules."""

    @staticmethod
    def now_str() -> str:
        """Return a unique timestamp suitable for output directory names."""
        import datetime as _dt
        return _dt.datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]


def run_super_analysis(
    cfg: AppConfig,
    console: Console,
    repo_path: str,
    language: str = "English",
    max_chains: int = 20,
) -> None:
    """Public synchronous wrapper used by the CLI command."""
    sa = SuperAnalysis(cfg, console, repo_path, language=language, max_chains=max_chains)
    try:
        asyncio.run(sa.run())
    except KeyboardInterrupt:
        console.print(f"\n[{DIM_GREY}]Super analysis interrupted.[/]")
