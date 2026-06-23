"""Command-line entry point for OpenMythos."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich import box

from openmythos import __version__
from openmythos.config import load_config, save_config, AppConfig
from openmythos.memory.rag import RAGStore, MEMORY_TYPES
from openmythos.ui.theme import OPENMYTHOS_THEME, BANNER, TAGLINE, NEON_GREEN, NEON_CYAN, NEON_AMBER, NEON_PURPLE, NEON_RED, DIM_GREY
from openmythos.ui.panels import welcome_panel, mode_select_panel, config_panel
from openmythos.tools.registry import TOOL_REGISTRY, total_tool_count

console = Console(theme=OPENMYTHOS_THEME, highlight=True)

@click.group(invoke_without_command=True)
@click.option("--base-url", envvar=["OPENMYTHOS_BASE_URL", "SOCRATES_BASE_URL"], default=None, help="LLM API base URL")
@click.option("--model", envvar=["OPENMYTHOS_MODEL", "SOCRATES_MODEL"], default=None, help="LLM model name")
@click.option("--api-key", envvar=["OPENMYTHOS_API_KEY", "SOCRATES_API_KEY"], default=None, help="LLM API key")
@click.option("--version", is_flag=True, default=False, help="Show version and exit")
@click.pass_context
def main(ctx: click.Context, base_url: Optional[str], model: Optional[str], api_key: Optional[str], version: bool) -> None:
    """Top-level ``openmythos`` command.

    When no subcommand is provided, the CLI opens an interactive mode selector.
    Subcommands reuse the config object stored in Click context.
    """
    if version:
        console.print(f"[bold {NEON_GREEN}]OpenMythos[/] v{__version__}")
        return

    cfg = load_config(
        override_base_url = base_url,
        override_model = model,
        override_api_key = api_key,
    )
    ctx.ensure_object(dict)
    ctx.obj["cfg"] = cfg

    if ctx.invoked_subcommand is None:
        _interactive_selector(cfg)

def _interactive_selector(cfg: AppConfig) -> None:
    """Render the startup menu for users who run plain ``openmythos``."""
    welcome_panel(console)
    console.print(mode_select_panel())
    console.print()

    while True:
        choice = Prompt.ask(
            f"[bold {NEON_GREEN}]Enter choice[/]",
            choices=["1", "2", "3", "4", "q"],
            show_choices=True,
        ).strip().lower()

        if choice == "q":
            console.print(f"[{DIM_GREY}]Goodbye.[/]")
            sys.exit(0)
        elif choice == "1":
            _run_chat(cfg)
            break
        elif choice == "2":
            _run_tui(cfg)
            break
        elif choice == "3":
            _run_config_editor(cfg)
        elif choice == "4":
            _run_super_analysis_interactive(cfg)
            break

@main.command("chat")
@click.option("--base-url", envvar=["OPENMYTHOS_BASE_URL", "SOCRATES_BASE_URL"], default=None)
@click.option("--model", envvar=["OPENMYTHOS_MODEL", "SOCRATES_MODEL"], default=None)
@click.option("--api-key", envvar=["OPENMYTHOS_API_KEY", "SOCRATES_API_KEY"], default=None)
@click.pass_context
def chat_cmd(ctx: click.Context, base_url: Optional[str], model: Optional[str], api_key: Optional[str]) -> None:
    """Start natural-language chat mode."""
    cfg = ctx.obj.get("cfg") if ctx.obj else None
    if cfg is None:
        cfg = load_config(base_url, model, api_key)
    elif any([base_url, model, api_key]):
        cfg = load_config(base_url, model, api_key)

    welcome_panel(console)
    _run_chat(cfg)

@main.command("tui")
@click.option("--base-url", envvar=["OPENMYTHOS_BASE_URL", "SOCRATES_BASE_URL"], default=None)
@click.option("--model", envvar=["OPENMYTHOS_MODEL", "SOCRATES_MODEL"], default=None)
@click.option("--api-key", envvar=["OPENMYTHOS_API_KEY", "SOCRATES_API_KEY"], default=None)
@click.pass_context
def tui_cmd(ctx: click.Context, base_url: Optional[str], model: Optional[str], api_key: Optional[str]) -> None:
    """Start the Textual terminal UI mode."""
    cfg = ctx.obj.get("cfg") if ctx.obj else None
    if cfg is None:
        cfg = load_config(base_url, model, api_key)
    _run_tui(cfg)

@main.command("super")
@click.option("--path", "-p", default=".", help="Path to codebase to analyze")
@click.option("--language", "-l", default="English", help="Output language for reports")
@click.option("--max-chains", default=20, help="Maximum number of attack chains to generate")
@click.option("--base-url", envvar=["OPENMYTHOS_BASE_URL", "SOCRATES_BASE_URL"], default=None)
@click.option("--model", envvar=["OPENMYTHOS_MODEL", "SOCRATES_MODEL"], default=None)
@click.option("--api-key", envvar=["OPENMYTHOS_API_KEY", "SOCRATES_API_KEY"], default=None)
@click.pass_context
def super_cmd(
    ctx: click.Context,
    path: str,
    language: str,
    max_chains: int,
    base_url: Optional[str],
    model: Optional[str],
    api_key: Optional[str],
) -> None:
    """Run the multi-phase repository analysis workflow."""
    cfg = ctx.obj.get("cfg") if ctx.obj else None
    if cfg is None:
        cfg = load_config(base_url, model, api_key)
    _run_super_analysis(cfg, repo_path=path, language=language, max_chains=max_chains)


@main.command("config")
@click.option("--set", "set_value", nargs=2, multiple=True, metavar="KEY VALUE", help="Set a config value")
@click.option("--show", is_flag=True, default=False, help="Show current config")
@click.pass_context
def config_cmd(ctx: click.Context, set_value: tuple, show: bool) -> None:
    """Show or update persisted user configuration."""
    cfg = ctx.obj.get("cfg") if ctx.obj else load_config()

    if set_value:
        for key, value in set_value:
            _apply_config_set(cfg, key, value)
        save_config(cfg)
        console.print(f"[bold {NEON_GREEN}] Configuration saved.[/]")

    if show or not set_value:
        console.print(config_panel(cfg.to_dict()))
        console.print(
            f"\n[{DIM_GREY}]Config file: ~/.openmythos/config.yaml[/]\n"
            f"[{DIM_GREY}]Set values: openmythos config --set llm.model gpt-4o[/]\n"
            f"[{DIM_GREY}]Env vars: OPENMYTHOS_API_KEY, OPENMYTHOS_BASE_URL, OPENMYTHOS_MODEL[/]"
        )

@main.command("tools")
@click.option("--category", "-c", default=None, help="Filter by category")
@click.pass_context
def tools_cmd(ctx: click.Context, category: Optional[str]) -> None:
    """Print the registered external tool catalog."""
    console.print(
        f"\n[bold {NEON_GREEN}]OPENMYTHOS Tool Arsenal[/] "
        f"[{NEON_CYAN}]{total_tool_count()} tools[/] across [bold]{len(TOOL_REGISTRY)}[/] categories\n"
    )

    cats = {category: TOOL_REGISTRY[category]} if category and category in TOOL_REGISTRY else TOOL_REGISTRY

    for cat_name, cat_tools in cats.items():
        table = Table(
            title=f"[bold {NEON_CYAN}]{cat_name.upper().replace('_',' ')}[/]",
            box=box.SIMPLE_HEAD,
            border_style=DIM_GREY,
            header_style=f"bold {NEON_AMBER}",
            show_lines=False,
            expand=True,
        )
        table.add_column("#", width=3, style=DIM_GREY)
        table.add_column("Tool", width=22, style=f"bold {NEON_CYAN}", no_wrap=True)
        table.add_column("Description")
        table.add_column("Install", style=f"italic {DIM_GREY}", max_width=35)

        for i, tool in enumerate(cat_tools, 1):
            table.add_row(
                str(i),
                tool["name"],
                tool["description"][:80],
                tool["install"][:35],
            )
        console.print(table)
        console.print()

@main.command("rag")
@click.option("--list", "action", flag_value="list", default=True, help="List all memories")
@click.option("--clear", "action", flag_value="clear", help="Clear all memories")
@click.option("--export", "action", flag_value="export", help="Export to JSON file")
@click.option("--import-file", "import_path", default=None, help="Import from JSON file")
@click.option("--type", "-t", default=None, help=f"Filter by type: {', '.join(MEMORY_TYPES)}")
@click.option("--output", "-o", default=None, help="Output file path for export")
@click.pass_context
def rag_cmd(ctx: click.Context, action: str, import_path: Optional[str], type: Optional[str], output: Optional[str]) -> None:
    """Inspect, export, import, or clear local RAG memories."""
    rag = RAGStore()

    if import_path:
        n = rag.import_from_file(import_path, merge=True)
        console.print(f"[bold {NEON_GREEN}] Imported {n} memories from {import_path}[/]")
        return

    if action == "clear":
        if type:
            n = rag.clear(type=type)
            console.print(f"[bold {NEON_AMBER}]Cleared {n} [{type}] memories.[/]")
        else:
            from rich.prompt import Confirm
            if Confirm.ask(f"[bold {NEON_RED}]Clear ALL {rag.count} memories?[/]", default=False):
                n = rag.clear()
                console.print(f"[bold {NEON_AMBER}]Cleared {n} memories.[/]")
        return

    if action == "export":
        path = output or str(Path.home() / ".openmythos" / "rag_export.json")
        n = rag.dump_to_file(path)
        console.print(f"[bold {NEON_GREEN}] Exported {n} memories -> {path}[/]")
        return

    counts = rag.type_counts()
    console.print(
        f"\n[bold {NEON_GREEN}] RAG Memory Store[/] "
        f"[{DIM_GREY}]{rag.path}[/]\n"
    )
    summary_table = Table(box=box.MINIMAL, show_header=False, expand=False)
    summary_table.add_column(style=f"bold {NEON_CYAN}")
    summary_table.add_column(style="white")
    summary_table.add_row("Total memories", str(rag.count))
    for mtype in MEMORY_TYPES:
        c = counts.get(mtype, 0)
        if c > 0:
            summary_table.add_row(mtype, str(c))
    console.print(summary_table)
    console.print()

    mems = rag.get_all(type_filter=type)
    if not mems:
        console.print(f"[{DIM_GREY}]No memories found.[/]")
        return

    detail_table = Table(
        box=box.SIMPLE_HEAD,
        border_style=DIM_GREY,
        header_style=f"bold {NEON_AMBER}",
        expand=True,
    )
    detail_table.add_column("ID", width=9, style=DIM_GREY)
    detail_table.add_column("Type", width=12, style=f"bold {NEON_CYAN}")
    detail_table.add_column("Date", width=11, style=DIM_GREY)
    detail_table.add_column("Summary")

    for m in mems[-40:]:
        mid = m.get("id", "")[:8]
        typ = m.get("type", "?")
        ts = m.get("metadata", {}).get("timestamp", "")[:10]
        summ = m.get("summary", "")[:100]
        detail_table.add_row(mid, typ, ts, summ)

    console.print(detail_table)
    if len(mems) > 40:
        console.print(f"[{DIM_GREY}] ... and {len(mems)-40} more. Use --type to filter.[/]")
    console.print()
    console.print(
        f"[{DIM_GREY}]Tips: "
        f"openmythos rag --type credential "
        f"openmythos rag --clear --type experience "
        f"openmythos rag --export -o dump.json[/]"
    )

@main.command("nodes")
@click.option("--clear", is_flag=True, default=False, help="Clear all compromised host records")
@click.pass_context
def nodes_cmd(ctx: click.Context, clear: bool) -> None:
    """Display compromised-host memories in a dashboard-like table."""
    rag = RAGStore()
    hosts = rag.get_nodes()

    if clear:
        n = rag.clear(type="host")
        console.print(f"[bold {NEON_AMBER}]Cleared {n} compromised host records.[/]")
        return

    console.print(
        f"\n[bold {NEON_GREEN}] NODES Compromised Hosts[/] "
        f"[{DIM_GREY}]{len(hosts)} host(s)[/]\n"
    )

    if not hosts:
        console.print(
            f"[{DIM_GREY}]No compromised hosts recorded yet.\n"
            f"OPENMYTHOS auto-logs pwned hosts when `mark_goal_complete` is called "
            f"with access evidence.[/]\n"
        )
        return

    t = Table(
        box=box.SIMPLE_HEAD,
        border_style=DIM_GREY,
        header_style=f"bold {NEON_AMBER}",
        expand=True,
    )
    t.add_column("#", width=4, style=DIM_GREY)
    t.add_column("IP", width=18, style=f"bold {NEON_GREEN}")
    t.add_column("Hostname", width=20)
    t.add_column("OS", width=20, style=DIM_GREY)
    t.add_column("Access", width=10, style=f"bold {NEON_AMBER}")
    t.add_column("Credentials", width=25, style=f"italic {NEON_CYAN}")
    t.add_column("Date", width=11, style=DIM_GREY)

    for i, h in enumerate(hosts, 1):
        meta = h.get("metadata", {})
        cred = meta.get("credentials", {})
        cred_str = ", ".join(f"{k}={v}" for k, v in cred.items())[:25] if cred else ""
        acc = meta.get("access_level", "?")
        acc_color = {
            "root": f"bold {NEON_RED}", "SYSTEM": f"bold {NEON_RED}",
            "admin": f"bold {NEON_AMBER}",
        }.get(acc, "")
        t.add_row(
            str(i),
            meta.get("ip", "?"),
            meta.get("hostname", ""),
            meta.get("os", ""),
            f"[{acc_color}]{acc}[/]" if acc_color else acc,
            cred_str,
            meta.get("timestamp", "")[:10],
        )

    console.print(t)
    console.print()
    console.print(f"[{DIM_GREY}]Use `openmythos nodes --clear` to remove all records.[/]")


@main.group("cve")
def cve_group() -> None:
    """Generate, validate, and responsibly submit CVE reporter drafts."""


def _read_json(path: Path) -> dict:
    try:
        value = json.loads(path.expanduser().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise click.ClickException(f"Unable to read JSON from {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise click.ClickException(f"Expected a JSON object in {path}")
    return value


def _resolve_session(value: str, output_dir: Path) -> Path:
    candidate = Path(value).expanduser()
    if candidate.is_file():
        return candidate
    named = output_dir / f"session-{value}.json"
    if named.is_file():
        return named
    legacy = Path.home() / ".socrates-kit" / "output" / f"session-{value}.json"
    if legacy.is_file():
        return legacy
    raise click.ClickException(
        f"Session not found: {value} (also checked {named})"
    )


def _finding_from_session(session: dict):
    from openmythos.cve import FindingInput

    goal = session.get("goal", {}) if isinstance(session.get("goal"), dict) else {}
    final = session.get("final_report", {})
    final = final if isinstance(final, dict) else {}
    report = str(final.get("report", "")).strip()
    evidence = final.get("evidence", "")
    if isinstance(evidence, (list, dict)):
        evidence = json.dumps(evidence, ensure_ascii=False)
    actions = session.get("actions", []) if isinstance(session.get("actions"), list) else []
    action_text = "\n".join(
        f"{item.get('tool', 'tool')}: {str(item.get('output', ''))[:1000]}"
        for item in actions[-20:] if isinstance(item, dict)
    )
    summary = report or action_text or str(goal.get("objective", "") or goal)
    combined = "\n".join((summary, str(evidence), action_text))
    references = list(dict.fromkeys(re.findall(r"https?://[^\s<>\]\)]+", combined)))
    title = str(goal.get("objective") or (report.splitlines()[0] if report else "Security vulnerability finding"))
    return FindingInput(
        title=title[:200],
        summary=summary[:20000],
        evidence=str(evidence)[:10000],
        affected_product=str(goal.get("target", "")),
        references=references[:20],
        target=str(goal.get("target", "")),
    )


@cve_group.command("gen")
@click.option("--session", "session_value", required=True, help="Session ID or session JSON path")
@click.option("--out", type=click.Path(path_type=Path), default=None, help="Exact output file path")
@click.pass_context
def cve_gen_cmd(ctx: click.Context, session_value: str, out: Optional[Path]) -> None:
    """Generate a CVE 5.1 reporter draft from a completed session."""
    from openmythos.cve import ReporterInfo, build_cve_record, save_record, validate_record
    from openmythos.llm.client import LLMClient

    cfg = ctx.obj["cfg"]
    session_path = _resolve_session(session_value, cfg.output_path)
    finding = _finding_from_session(_read_json(session_path))
    reporter = ReporterInfo(cfg.cve.reporter_name, cfg.cve.reporter_org)
    try:
        record = asyncio.run(build_cve_record(LLMClient(cfg), finding, reporter))
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    if out:
        out = out.expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        path = out
    else:
        path = save_record(record, cfg.output_path)
    errors = validate_record(record)
    color = NEON_AMBER if errors else NEON_GREEN
    status = f"Saved with {len(errors)} validation error(s)" if errors else "Generated and validated"
    console.print(Panel(
        f"[bold {color}]{status}[/]\n{path}\n\n"
        "Reporter draft only — use solely for authorized testing and responsible disclosure.",
        title="CVE 5.1 Reporter Draft", border_style=color,
    ))
    for error in errors:
        console.print(f"[{NEON_AMBER}]• {error}[/]")


@cve_group.command("validate")
@click.argument("record_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def cve_validate_cmd(record_path: Path) -> None:
    """Validate an existing CVE reporter draft."""
    from openmythos.cve import validate_record

    errors = validate_record(_read_json(record_path))
    if errors:
        for error in errors:
            console.print(f"[{NEON_RED}]• {error}[/]")
        raise click.ClickException(f"Record failed validation with {len(errors)} error(s)")
    console.print(f"[bold {NEON_GREEN}] Valid CVE Record Format 5.1 reporter draft.[/]")


@cve_group.command("submit")
@click.argument("record_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--repo", default=None, help="GitHub repository in owner/name form")
@click.option("--token", envvar=["OPENMYTHOS_GH_TOKEN", "SOCRATES_GH_TOKEN", "GITHUB_TOKEN"], default=None, help="GitHub token")
@click.option("--submit", "do_submit", is_flag=True, default=False, help="Actually send the advisory")
@click.option("--no-request-cve", is_flag=True, default=False, help="Do not request CVE allocation")
@click.pass_context
def cve_submit_cmd(
    ctx: click.Context,
    record_path: Path,
    repo: Optional[str],
    token: Optional[str],
    do_submit: bool,
    no_request_cve: bool,
) -> None:
    """Create a GitHub private security advisory (dry-run by default)."""
    from openmythos.cve import GitHubAdvisorySubmitter, validate_record

    cfg = ctx.obj["cfg"]
    record = _read_json(record_path)
    errors = validate_record(record)
    if errors:
        raise click.ClickException("Refusing submission because validation failed: " + "; ".join(errors))
    target_repo = repo or cfg.cve.github_repo
    if not target_repo:
        raise click.ClickException("GitHub repository is required (--repo owner/name or cve.github_repo)")
    try:
        submitter = GitHubAdvisorySubmitter(token or cfg.cve.github_token, target_repo)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    payload = submitter._payload(record)
    console.print(Panel(
        json.dumps(payload, ensure_ascii=False, indent=2),
        title=f"GitHub advisory payload → {target_repo}", border_style=NEON_AMBER,
    ))
    if do_submit and cfg.confirm_dangerous and not Confirm.ask(
        "Create this private advisory and begin responsible disclosure?", default=False
    ):
        console.print(f"[{DIM_GREY}]Submission cancelled.[/]")
        return
    request_cve = (not no_request_cve) and cfg.cve.auto_request_cve
    result = submitter.submit(record, request_cve=request_cve, dry_run=not do_submit)
    color = NEON_GREEN if result.ok else NEON_RED
    details = result.message
    if result.target_url:
        details += f"\nTarget: {result.target_url}"
    if result.advisory_url:
        details += f"\nAdvisory: {result.advisory_url}"
    console.print(Panel(details, title="CVE responsible disclosure", border_style=color))
    if not result.ok:
        raise click.ClickException(result.message)


@cve_group.command("mitre-form")
@click.argument("record_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def cve_mitre_form_cmd(record_path: Path) -> None:
    """Print paste-ready MITRE form content; this command never submits it."""
    record = _read_json(record_path)
    cna = record.get("containers", {}).get("cna", {})
    affected = (cna.get("affected") or [{}])[0]
    problem = (cna.get("problemTypes") or [{}])[0]
    cwes = [item.get("cweId", "") for item in problem.get("descriptions", [])]
    refs = [item.get("url", "") for item in cna.get("references", [])]
    text = (
        f"Vulnerability title:\n{cna.get('title', '')}\n\n"
        f"Description:\n{(cna.get('descriptions') or [{}])[0].get('value', '')}\n\n"
        f"Affected vendor/product:\n{affected.get('vendor', '')} / {affected.get('product', '')}\n\n"
        f"Affected versions:\n{', '.join(v.get('version', '') for v in affected.get('versions', []))}\n\n"
        f"CWE:\n{', '.join(filter(None, cwes))}\n\n"
        f"References:\n" + "\n".join(filter(None, refs))
    )
    console.print(Panel(text, title="MITRE form text (manual submission only)", border_style=NEON_CYAN))

def _run_chat(cfg: AppConfig) -> None:
    """Instantiate and run chat mode, handling Ctrl-C gracefully."""
    _check_api_key(cfg)
    from openmythos.modes.chat_mode import ChatMode
    mode = ChatMode(cfg, console)
    try:
        asyncio.run(mode.run())
    except KeyboardInterrupt:
        console.print(f"\n[{DIM_GREY}]Operation interrupted.[/]")


def _run_super_analysis_interactive(cfg: AppConfig) -> None:
    """Prompt for Super Analysis settings before launching it."""
    _check_api_key(cfg)
    console.print(f"\n[bold {NEON_GREEN}] SUPER ANALYSIS MODE[/]\n")
    repo_path = Prompt.ask(
        f"[bold {NEON_CYAN}]Repository / codebase path[/]",
        default=".",
    ).strip()
    language = Prompt.ask(
        f"[bold {NEON_CYAN}]Preferred output language[/]",
        default="English",
    ).strip()
    _run_super_analysis(cfg, repo_path=repo_path, language=language)


def _run_super_analysis(
    cfg: AppConfig,
    repo_path: str = ".",
    language: str = "English",
    max_chains: int = 20,
) -> None:
    """Launch Super Analysis with already-known settings."""
    _check_api_key(cfg)
    from openmythos.modes.super_analysis import run_super_analysis
    run_super_analysis(cfg, console, repo_path, language=language, max_chains=max_chains)


def _run_tui(cfg: AppConfig) -> None:
    """Launch the Textual application."""
    _check_api_key(cfg)
    from openmythos.modes.tui_mode import run_tui
    run_tui(cfg)

def _run_config_editor(cfg: AppConfig) -> None:
    """Small interactive editor for common LLM settings."""
    console.print(config_panel(cfg.to_dict()))
    console.print()

    console.print(f"[{DIM_GREY}]Press Enter to keep current value.[/]\n")

    new_url = Prompt.ask(
        f"[bold {NEON_CYAN}]LLM Base URL[/]",
        default=cfg.llm.base_url,
    )
    new_model = Prompt.ask(
        f"[bold {NEON_CYAN}]Model[/]",
        default=cfg.llm.model,
    )
    new_key = Prompt.ask(
        f"[bold {NEON_CYAN}]API Key[/]",
        default=cfg.llm.api_key or "",
        password=True,
    )

    cfg.llm.base_url = new_url
    cfg.llm.model = new_model
    cfg.llm.api_key = new_key

    save_config(cfg)
    console.print(f"\n[bold {NEON_GREEN}] Configuration saved.[/]\n")

def _check_api_key(cfg: AppConfig) -> None:
    """Warn when no API key is configured, but allow local providers."""
    if not cfg.llm.api_key:
        console.print(
            Panel(
                f"[bold {NEON_AMBER}] No API key configured.[/]\n\n"
                f"Set your key via:\n"
                f" [bold]export OPENMYTHOS_API_KEY=sk-...[/]\n"
                f" or: [bold]openmythos config --set llm.api_key sk-...[/]\n\n"
                f"[{DIM_GREY}]Continuing anyway some providers don't require a key (Ollama, etc.)[/]",
                border_style=NEON_AMBER,
                box=box.MINIMAL,
            )
        )

def _apply_config_set(cfg: AppConfig, key: str, value: str) -> None:
    """Apply ``section.field value`` updates from ``openmythos config --set``."""
    parts = key.split(".")
    if len(parts) == 2:
        section, field = parts
        if section == "llm" and hasattr(cfg.llm, field):
            current = getattr(cfg.llm, field)
            if isinstance(current, int):
                setattr(cfg.llm, field, int(value))
            elif isinstance(current, float):
                setattr(cfg.llm, field, float(value))
            else:
                setattr(cfg.llm, field, value)
        elif section == "cve" and hasattr(cfg.cve, field):
            current = getattr(cfg.cve, field)
            if isinstance(current, bool):
                setattr(cfg.cve, field, value.strip().lower() in {"1", "true", "yes", "on"})
            elif isinstance(current, int):
                setattr(cfg.cve, field, int(value))
            else:
                setattr(cfg.cve, field, value)
        else:
            console.print(f"[{NEON_AMBER}]Unknown config key: {key}[/]")
    else:
        console.print(f"[{NEON_AMBER}]Invalid key format (expected section.field): {key}[/]")

if __name__ == "__main__":
    main()
