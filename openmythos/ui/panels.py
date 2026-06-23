"""Rich panel builders shared by CLI and agent output."""

from __future__ import annotations

from datetime import datetime

from rich import box
from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from openmythos.ui.theme import (
    BANNER,
    TAGLINE,
    NEON_GREEN,
    NEON_RED,
    NEON_CYAN,
    NEON_AMBER,
    NEON_PURPLE,
    DIM_GREY,
)


def welcome_panel(console: Console) -> None:
    """Print the startup banner and tagline."""
    console.print()
    console.print(BANNER)
    console.print(Align.center(TAGLINE))
    console.print()
    console.print(
        Rule(
            title="[bold #00ff41]Red Team Console - Tools, Memory, Momentum[/]",
            style=f"dim {NEON_GREEN}",
        )
    )
    console.print()


def mode_select_panel() -> Panel:
    """Build the interactive mode-selection panel."""
    table = Table.grid(padding=(0, 4))
    table.add_column(style=f"bold {NEON_CYAN}", no_wrap=True)
    table.add_column()

    table.add_row(
        "[ 1 ] Chat Mode",
        "[dim]Describe the job; OpenMythos builds the plan and runs the tools[/]",
    )
    table.add_row(
        "[ 2 ] TUI Mode",
        "[dim]Pick a workflow from a terminal menu and stay in control[/]",
    )
    table.add_row(
        "[ 3 ] Config",
        "[dim]Set the model endpoint, API key, and runtime limits[/]",
    )
    table.add_row(
        "[ 4 ] Super Analysis",
        "[dim]Scan a codebase, link findings, and draft attack-chain reports[/]",
    )
    table.add_row(
        "[ q ] Quit",
        "",
    )

    return Panel(
        table,
        title=f"[bold {NEON_GREEN}] SELECT MODE [/]",
        border_style=NEON_GREEN,
        box=box.DOUBLE_EDGE,
        padding=(1, 3),
    )


def goal_panel(goal: dict) -> Panel:
    """Render a normalized goal dictionary for user confirmation."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style=f"bold {NEON_CYAN}", no_wrap=True, width=18)
    table.add_column(style="white")

    table.add_row("Target", goal.get("target", "N/A"))
    table.add_row("Objective", goal.get("objective", "N/A"))
    table.add_row("Category", f"[{NEON_PURPLE}]{goal.get('attack_category', 'N/A')}[/]")
    table.add_row("Scope", ", ".join(goal.get("scope", [])) or "Same as target")
    table.add_row("Constraints", ", ".join(goal.get("constraints", [])) or "None")

    if goal.get("cve_context"):
        table.add_row(
            "CVEs",
            f"[{NEON_AMBER}]{len(goal['cve_context'])} CVE(s) loaded[/]",
        )

    return Panel(
        table,
        title=f"[bold {NEON_GREEN}] ATTACK GOAL [/]",
        border_style=NEON_GREEN,
        box=box.HEAVY,
        padding=(1, 2),
    )


def _severity_color(score: float | None) -> str:
    """Map a CVSS score to the UI color used in CVE tables."""
    if score is None:
        return DIM_GREY
    if score >= 9.0:
        return NEON_RED
    if score >= 7.0:
        return NEON_AMBER
    if score >= 4.0:
        return "yellow"
    return "green"


def cve_table(cves: list[dict]) -> Table:
    """Render NVD CVE results in a compact Rich table."""
    table = Table(
        title=f"[bold {NEON_GREEN}]CVE Search Results[/]",
        box=box.SIMPLE_HEAD,
        border_style=DIM_GREY,
        header_style=f"bold {NEON_CYAN}",
        show_lines=True,
    )
    table.add_column("CVE ID", style="bold white", no_wrap=True)
    table.add_column("CVSS", justify="center", no_wrap=True)
    table.add_column("Severity", justify="center", no_wrap=True)
    table.add_column("Description", max_width=60)
    table.add_column("Published", no_wrap=True, style=DIM_GREY)

    for cve in cves:
        cve_id = cve.get("id", "N/A")
        score = cve.get("cvss_score")
        sev = cve.get("severity", "UNKNOWN")
        desc = cve.get("description", "")[:200]
        pub = cve.get("published", "")[:10]
        color = _severity_color(score)

        table.add_row(
            f"[bold white]{cve_id}[/]",
            f"[{color}]{score or '?'}[/]",
            f"[{color}]{sev}[/]",
            desc,
            pub,
        )

    return table


def tool_header(tool_name: str, params: dict) -> Panel:
    """Show the next tool call before execution starts."""
    param_str = " ".join(f"[{NEON_AMBER}]{k}[/]=[white]{v}[/]" for k, v in params.items())
    body = Text.from_markup(
        f"[bold {NEON_CYAN}]{tool_name}[/] {param_str}"
    )
    return Panel(
        body,
        title=f"[{DIM_GREY}]TOOL CALL[/]",
        border_style=NEON_CYAN,
        box=box.MINIMAL,
        padding=(0, 1),
    )


def tool_result_panel(tool_name: str, output: str, success: bool = True) -> Panel:
    """Render a bounded preview of a completed tool's output."""
    color = NEON_GREEN if success else NEON_RED
    label = "OUTPUT" if success else "ERROR"

    if len(output) > 8000:
        output = output[:8000] + f"\n[{DIM_GREY}]... (truncated)[/]"
    return Panel(
        output,
        title=f"[{color}] {tool_name} - {label} [/]",
        border_style=color,
        box=box.SIMPLE,
        padding=(0, 1),
    )


def iteration_header(n: int, thought: str | None = None) -> Panel:
    """Render the loop iteration separator shown in CLI output."""
    ts = datetime.now().strftime("%H:%M:%S")
    title = f"[{NEON_GREEN}] ITER {n:>3} [dim]- {ts}[/][/]"
    body = f"[italic {NEON_PURPLE}]{thought}[/]" if thought else ""
    return Panel(body or " ", title=title, border_style=DIM_GREY, box=box.MINIMAL, padding=(0, 1))


def goal_complete_panel(report: str, objectives: list[str]) -> Panel:
    """Render the final goal-completion report."""
    obj_list = "\n".join(f" [bold {NEON_GREEN}]*[/] {o}" for o in objectives)
    body = f"{obj_list}\n\n[white]{report}[/]"
    return Panel(
        body,
        title=f"[bold {NEON_GREEN}] GOAL ACHIEVED [/]",
        border_style=NEON_GREEN,
        box=box.DOUBLE_EDGE,
        padding=(1, 2),
    )


def execution_report_panel(
    iterations: int,
    elapsed_sec: int,
    objectives: list[str],
    report: str,
    recs: str = "",
) -> Panel:
    """Render a short execution summary after completion."""
    mins = elapsed_sec // 60
    secs = elapsed_sec % 60
    duration_str = f"{mins}m {secs}s" if mins else f"{secs}s"

    table = Table.grid(padding=(0, 2))
    table.add_column(style=f"bold {NEON_CYAN}", no_wrap=True, width=20)
    table.add_column(style="white")

    table.add_row("Iterations", f"[bold {NEON_GREEN}]{iterations}[/]")
    table.add_row("Duration", f"[bold {NEON_AMBER}]{duration_str}[/]")
    table.add_row("Objectives achieved", str(len(objectives)))

    report_snippet = report[:300].strip()
    if report_snippet:
        table.add_row(
            "Report (preview)",
            f"[dim]{report_snippet}...[/]" if len(report) > 300 else report_snippet,
        )

    if recs:
        first_rec = recs.splitlines()[0][:120]
        table.add_row("Top recommendation", f"[italic white]{first_rec}[/]")

    return Panel(
        table,
        title=f"[bold {NEON_AMBER}] EXECUTION REPORT [/]",
        border_style=NEON_AMBER,
        box=box.HEAVY,
        padding=(1, 2),
    )


def error_panel(msg: str) -> Panel:
    """Render errors consistently across modes."""
    return Panel(
        f"[bold {NEON_RED}]{msg}[/]",
        title=f"[bold {NEON_RED}] ERROR [/]",
        border_style=NEON_RED,
        box=box.HEAVY,
        padding=(0, 2),
    )


def routing_panel(category: str, reason: str) -> Panel:
    """Show the category chosen by the tool router."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style=f"bold {NEON_CYAN}", no_wrap=True, width=16)
    table.add_column()
    table.add_row("Category", f"[bold {NEON_GREEN}]{category}[/]")
    table.add_row("Reason", f"[italic white]{reason}[/]")
    return Panel(
        table,
        title=f"[{NEON_PURPLE}] TOOL ROUTING [/]",
        border_style=NEON_PURPLE,
        box=box.MINIMAL,
        padding=(0, 1),
    )


def config_panel(cfg: dict) -> Panel:
    """Render current config without exposing the raw API key."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style=f"bold {NEON_CYAN}", no_wrap=True, width=20)
    table.add_column(style="white")

    llm = cfg.get("llm", {})
    table.add_row("Base URL", llm.get("base_url", "N/A"))
    table.add_row("Model", f"[bold {NEON_GREEN}]{llm.get('model', 'N/A')}[/]")
    table.add_row("API Key", "****" if llm.get("api_key") else f"[{NEON_RED}]NOT SET[/]")
    table.add_row("Temperature", str(llm.get("temperature", 0.1)))
    table.add_row("Max Tokens", str(llm.get("max_tokens", 8192)))

    return Panel(
        table,
        title=f"[bold {NEON_GREEN}] CONFIGURATION [/]",
        border_style=NEON_GREEN,
        box=box.HEAVY,
        padding=(1, 2),
    )
