"""Textual-based terminal UI mode."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.console import Console
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, ScrollableContainer
from textual.screen import Screen, ModalScreen
from textual.widgets import (
    Button,
    Footer,
    Header,
    Input,
    Label,
    ListItem,
    ListView,
    RichLog,
    Static,
    TextArea,
)
from textual import on, work

from openmythos.agent.goal import GoalConfig
from openmythos.agent.loop import AgentLoop, CodeAuditLoop, ChainExploitLoop
from openmythos.agent.memory import SessionMemory
from openmythos.config import AppConfig
from openmythos.llm.client import LLMClient
from openmythos.memory.rag import RAGStore
from openmythos.tools.executor import ToolExecutor
from openmythos.tools.registry import get_category_tools, get_code_audit_tools, get_chain_exploit_tools
from openmythos.tools.router import ToolRouter

MENU_ITEMS = [
    (" Full Penetration Testing", "full_pentest", "recon"),
    (" Web Vulnerability Scan", "web_scan", "web"),
    (" SQL Injection Testing", "sqli", "web"),
    (" Subdomain & Asset Discovery", "recon", "recon"),
    (" Vulnerability Exploitation", "exploit", "exploit"),
    (" Password Bruteforce & Hash Cracking", "password", "password"),
    (" Network Attack & Sniffing", "network", "network"),
    (" Post-Exploitation & Lateral Movement", "post_exploit", "post_exploit"),
    (" OSINT Information Gathering", "osint", "osint"),
    (" Automated Code Audit", "code_audit", "code_audit"),
    (" Construct Attack Chain", "chain_exploit", "chain_exploit"),
    (" Nodes Dashboard", "nodes", "nodes"),
    (" RAG Memory Management", "rag", "rag"),
    (" Configuration Settings", "config", "config"),
    (" Quit", "quit", "quit"),
]

APP_CSS = """
Screen {
    background: #0a0a0f;
}

#logo {
    color: #00ff41;
    text-style: bold;
    padding: 1 2;
    text-align: center;
}

#tagline {
    color: #444466;
    text-align: center;
    padding: 0 2 1 2;
}

#menu-container {
    width: 50;
    height: 100%;
    border: solid #1a2a1a;
    background: #080810;
    padding: 1;
}

#menu-title {
    color: #00ff41;
    text-style: bold;
    text-align: center;
    padding: 0 0 1 0;
    border-bottom: solid #1a3a1a;
}

ListView {
    background: transparent;
    border: none;
}

ListItem {
    color: #aaaaaa;
    padding: 0 1;
}

ListItem:hover {
    background: #0f2a0f;
    color: #00ff41;
}

ListItem.--highlight {
    background: #003300;
    color: #00ff41;
    text-style: bold;
}

#info-panel {
    width: 1fr;
    height: 100%;
    padding: 1 2;
    border-left: solid #1a2a1a;
}

#info-title {
    color: #00d4ff;
    text-style: bold;
    margin-bottom: 1;
}

#info-body {
    color: #666688;
}

GoalConfigScreen {
    background: #0a0a0f;
}

#form-container {
    margin: 2 4;
    padding: 2;
    border: double #00ff41;
    background: #060610;
}

#form-title {
    color: #00ff41;
    text-style: bold;
    text-align: center;
    padding: 0 0 1 0;
    border-bottom: solid #003300;
    margin-bottom: 1;
}

.form-label {
    color: #00d4ff;
    text-style: bold;
    margin: 1 0 0 0;
}

Input {
    background: #0d0d1a;
    border: solid #333355;
    color: #ffffff;
}

Input:focus {
    border: solid #00ff41;
}

TextArea {
    background: #0d0d1a;
    border: solid #333355;
    color: #ffffff;
    height: 4;
}

TextArea:focus {
    border: solid #00ff41;
}

#form-buttons {
    margin-top: 2;
    align: center middle;
    height: 3;
}

.btn-start {
    background: #003300;
    color: #00ff41;
    border: solid #00ff41;
    margin: 0 1;
}

.btn-start:hover {
    background: #00ff41;
    color: #000000;
}

.btn-cancel {
    background: #1a0000;
    color: #ff2244;
    border: solid #ff2244;
    margin: 0 1;
}

.btn-cancel:hover {
    background: #ff2244;
    color: #000000;
}

AgentOutputScreen {
    background: #080810;
}

#output-header {
    color: #00ff41;
    text-style: bold;
    text-align: center;
    background: #050510;
    padding: 0 2;
    border-bottom: solid #003300;
}

#output-log {
    height: 1fr;
    background: #040408;
    border: solid #1a2a1a;
    margin: 1;
}

#output-controls {
    height: 3;
    margin: 0 1 1 1;
}

#nodes-controls {
    height: 3;
    margin: 0 1 1 1;
    align: center middle;
}

#output-status {
    color: #666688;
    content-align: left middle;
    padding: 0 1;
    width: 1fr;
}

#stop-btn {
    background: #1a0000;
    color: #ff2244;
    border: solid #ff2244;
    margin: 0 1;
    min-width: 20;
    height: 3;
}

ConfigScreen {
    background: #0a0a0f;
}

#config-container {
    margin: 2 4;
    padding: 2;
    border: double #00ff41;
    background: #060610;
}

#config-title {
    color: #00ff41;
    text-style: bold;
    text-align: center;
    padding: 0 0 1 0;
    border-bottom: solid #003300;
    margin-bottom: 1;
}
"""

class MainMenuScreen(Screen):
    """Top-level menu that routes users into workflows or utility screens."""

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("escape", "quit", "Quit"),
    ]

    def compose(self) -> ComposeResult:
        """Build the main two-column menu layout."""
        yield Header(show_clock=True)
        with Horizontal():
            with Vertical(id="menu-container"):
                yield Static(" SELECT OPERATION ", id="menu-title")
                yield ListView(
                    *[ListItem(Label(item[0]), id=f"menu-{item[1]}") for item in MENU_ITEMS],
                    id="main-menu",
                )
            with Vertical(id="info-panel"):
                yield Static(
                    "[bold #00ff41]OPENMYTHOS[/]\n[dim #00d4ff]LLM-guided red team console[/]",
                    id="info-title",
                    markup=True,
                )
                yield Static(
                    "[dim #444466]"
                    "Select an operation from the menu to begin.\n\n"
                    "- [#00d4ff]Chat Mode[/]: start with [bold]openmythos chat[/]\n"
                    "  when you want OpenMythos to turn a goal into a plan.\n\n"
                    "- [#00d4ff]TUI Mode[/]: choose the workflow yourself and\n"
                    "  let the console handle the tool run.\n\n"
                    "[#00ff41]74+ security tools[/] across 8 categories.\n"
                    "Missing tools are installed when the run needs them.\n"
                    "[/]",
                    id="info-body",
                    markup=True,
                )
        yield Footer()

    @on(ListView.Selected, "#main-menu")
    def on_menu_selected(self, event: ListView.Selected) -> None:
        """Open the screen associated with the selected menu item."""
        item_id = event.item.id or ""
        action = item_id.replace("menu-", "")

        if action == "quit":
            self.app.exit()
        elif action == "config":
            self.app.push_screen(ConfigScreen(self.app.cfg))
        elif action == "nodes":
            self.app.push_screen(NodesScreen())
        elif action == "rag":
            self.app.push_screen(RAGScreen())
        elif action in ("code_audit", "full_pentest", "chain_exploit"):
            cat = "code_audit" if action == "code_audit" else (
                "chain_exploit" if action == "chain_exploit" else "recon"
            )
            self.app.push_screen(GoalConfigScreen(action, cat))
        else:
            category = next((item[2] for item in MENU_ITEMS if item[1] == action), "recon")
            self.app.push_screen(GoalConfigScreen(action, category))

    def action_quit(self) -> None:
        """Keyboard shortcut handler for quitting the TUI."""
        self.app.exit()

class GoalConfigScreen(Screen):
    """Form screen that turns menu choices into a ``GoalConfig``."""

    BINDINGS = [
        Binding("escape", "go_back", "Back"),
        Binding("ctrl+s", "submit", "Start"),
    ]

    def __init__(self, operation: str, category: str) -> None:
        """Remember the selected operation and default tool category."""
        super().__init__()
        self.operation = operation
        self.category = category

    def _operation_title(self) -> str:
        """Return the human-readable title shown at the top of the form."""
        item = next((i for i in MENU_ITEMS if i[1] == self.operation), None)
        return item[0] if item else self.operation

    def compose(self) -> ComposeResult:
        """Build the target/objective/scope form."""
        yield Header(show_clock=True)
        with ScrollableContainer():
            with Container(id="form-container"):
                yield Static(
                    f" {self._operation_title()}",
                    id="form-title",
                )

                yield Static("Target", classes="form-label")
                yield Input(
                    placeholder="IP, domain, URL, file path, or GitHub URL",
                    id="target",
                )

                yield Static("Objective", classes="form-label")
                yield Input(
                    placeholder="What do you want to achieve? e.g. 'Get RCE on the web server'",
                    id="objective",
                )

                yield Static("Scope (optional, comma-separated)", classes="form-label")
                yield Input(
                    placeholder="192.168.1.0/24, *.example.com",
                    id="scope",
                )

                yield Static("Constraints (optional, comma-separated)", classes="form-label")
                yield Input(
                    placeholder="No DoS, stealth mode, no account lockout",
                    id="constraints",
                )

                if self.category in ("code_audit", "chain_exploit"):
                    yield Static("Path / GitHub URL", classes="form-label")
                    yield Input(
                        placeholder="https://github.com/user/repo or /path/to/code",
                        id="audit-path",
                    )

                yield Static("Preferred Output Language", classes="form-label")
                yield Input(
                    placeholder="e.g. English, Chinese, Japanese...",
                    id="pref-lang",
                    value="English",
                )

                yield Static("Additional Notes (optional)", classes="form-label")
                yield TextArea(id="notes")

                with Horizontal(id="form-buttons"):
                    yield Button("▶ START OPERATION", id="btn-start", classes="btn-start")
                    yield Button(" CANCEL", id="btn-cancel", classes="btn-cancel")
        yield Footer()

    @on(Button.Pressed, "#btn-start")
    def on_start(self) -> None:
        """Validate form input and push the agent output screen."""
        target = self.query_one("#target", Input).value.strip()
        objective = self.query_one("#objective", Input).value.strip()
        scope_raw = self.query_one("#scope", Input).value.strip()
        constr_raw = self.query_one("#constraints", Input).value.strip()
        pref_lang = self.query_one("#pref-lang", Input).value.strip() or "English"

        if not target or not objective:
            self.app.notify("Target and Objective are required!", severity="error")
            return

        audit_path = ""
        if self.category == "code_audit":
            try:
                audit_path = self.query_one("#audit-path", Input).value.strip()
            except Exception:
                pass

        scope = [s.strip() for s in scope_raw.split(",") if s.strip()]
        constraints = [s.strip() for s in constr_raw.split(",") if s.strip()]

        goal = GoalConfig(
            target = target,
            objective = objective,
            attack_category = self.category,
            scope = scope,
            constraints = constraints,
            mode = "tui",
            preferred_language = pref_lang,
        )

        self.app.push_screen(
            AgentOutputScreen(goal, audit_path or None, self.app.cfg)
        )

    @on(Button.Pressed, "#btn-cancel")
    def on_cancel(self) -> None:
        """Return to the previous screen without starting a run."""
        self.app.pop_screen()

    def action_go_back(self) -> None:
        """Keyboard shortcut handler for leaving the form."""
        self.app.pop_screen()

    def action_submit(self) -> None:
        """Keyboard shortcut handler for submitting the form."""
        self.on_start()

class AgentOutputScreen(Screen):
    """Screen that runs an agent and streams its output into a RichLog."""

    BINDINGS = [
        Binding("escape", "go_back", "Back to Menu"),
        Binding("ctrl+c", "stop_agent", "Stop Agent"),
    ]

    def __init__(self, goal: GoalConfig, audit_path: Optional[str], cfg: AppConfig) -> None:
        """Store the goal/config needed by the background worker."""
        super().__init__()
        self.goal = goal
        self.audit_path = audit_path
        self.cfg = cfg
        self._stopped = False

    def compose(self) -> ComposeResult:
        """Build the live output view and stop control."""
        yield Header(show_clock=True)
        yield Static(
            f" {self.goal.objective} › Target: {self.goal.target}",
            id="output-header",
        )
        yield RichLog(id="output-log", highlight=True, markup=True)
        with Horizontal(id="output-controls"):
            yield Static("", id="output-status")
            yield Button("■ STOP", id="stop-btn")
        yield Footer()

    def on_mount(self) -> None:
        """Start the agent worker as soon as the screen appears."""
        self.run_agent()

    @work(exclusive=True, thread=True)
    def run_agent(self) -> None:
        """Run the async agent loop inside Textual's worker thread."""
        log = self.query_one("#output-log", RichLog)

        from io import StringIO
        from rich.console import Console as _Console

        class TUIConsole:
            """Small Rich-console adapter that writes into the Textual log."""

            def print(self, *args, **kwargs):
                """Render Rich markup to a string and append it to RichLog."""
                from rich.text import Text
                from rich.console import Console as _C
                buf = StringIO()
                c = _C(file=buf, highlight=False, markup=True)
                c.print(*args, **kwargs)
                line = buf.getvalue()
                self.app_ref.call_from_thread(log.write, line)

            def status(self, *args, **kwargs):
                """Return a no-op status context for code expecting Rich Console."""
                from contextlib import contextmanager
                @contextmanager
                def _noop():
                    yield
                return _noop()

        proxy_console = TUIConsole()
        proxy_console.app_ref = self.app

        console = proxy_console

        llm = LLMClient(self.cfg)
        executor = ToolExecutor(console)
        router = ToolRouter(llm, console)
        rag = RAGStore()

        session_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
        self.goal.session_id = session_id
        output_dir = self.cfg.output_path
        output_dir.mkdir(parents=True, exist_ok=True)
        memory = SessionMemory(session_id, output_dir)

        async def _run():
            """Select the correct loop class and run it asynchronously."""
            if self.goal.attack_category == "code_audit" and self.audit_path:
                tools = get_code_audit_tools()
                agent = CodeAuditLoop(
                    llm, executor, memory, console,
                    rag = rag,
                    max_iterations = self.cfg.max_loop_iterations,
                )
                await agent.run_audit(self.audit_path, self.goal, tools)
            elif self.goal.attack_category == "chain_exploit":
                tools = get_chain_exploit_tools()
                agent = ChainExploitLoop(
                    llm, executor, memory, console,
                    rag = rag,
                    max_iterations = self.cfg.max_loop_iterations,
                )
                await agent.run(self.goal, tools)
            else:
                category, tools = await router.route(self.goal.objective, self.goal.target)
                self.goal.attack_category = category
                agent = AgentLoop(
                    llm, executor, memory, console,
                    rag = rag,
                    max_iterations = self.cfg.max_loop_iterations,
                )
                await agent.run(self.goal, tools)

        asyncio.run(_run())

        saved = memory.save(self.goal.to_dict())
        self.app.call_from_thread(
            self.query_one("#output-status", Static).update,
            f"[dim]Session saved -> {saved}[/]",
        )

    @on(Button.Pressed, "#stop-btn")
    def on_stop(self) -> None:
        """Stop button handler. Currently returns to the previous screen."""
        self._stopped = True
        self.app.pop_screen()

    def action_go_back(self) -> None:
        """Keyboard shortcut handler for leaving the output screen."""
        self.app.pop_screen()

    def action_stop_agent(self) -> None:
        """Keyboard shortcut handler mapped to Ctrl-C."""
        self.app.pop_screen()

class ConfigScreen(Screen):
    """Editable TUI screen for persisted app configuration."""

    BINDINGS = [Binding("escape", "go_back", "Back")]

    def __init__(self, cfg: AppConfig) -> None:
        """Hold a mutable config object until the user saves."""
        super().__init__()
        self.cfg = cfg

    def compose(self) -> ComposeResult:
        """Build the config form fields."""
        yield Header(show_clock=True)
        with ScrollableContainer():
            with Container(id="config-container"):
                yield Static(" CONFIGURATION", id="config-title")

                yield Static("LLM Base URL", classes="form-label")
                yield Input(value=self.cfg.llm.base_url, id="cfg-base-url")

                yield Static("Model Name", classes="form-label")
                yield Input(value=self.cfg.llm.model, id="cfg-model")

                yield Static("API Key", classes="form-label")
                yield Input(value=self.cfg.llm.api_key, password=True, id="cfg-api-key")

                yield Static("Temperature (0.0–1.0)", classes="form-label")
                yield Input(value=str(self.cfg.llm.temperature), id="cfg-temp")

                yield Static("Max Tokens", classes="form-label")
                yield Input(value=str(self.cfg.llm.max_tokens), id="cfg-max-tokens")

                yield Static("NVD API Key (optional)", classes="form-label")
                yield Input(value=self.cfg.cve.nvd_api_key, id="cfg-nvd-key")

                with Horizontal(id="form-buttons"):
                    yield Button(" SAVE", id="btn-save-cfg", classes="btn-start")
                    yield Button(" CANCEL", id="btn-cancel-cfg", classes="btn-cancel")
        yield Footer()

    @on(Button.Pressed, "#btn-save-cfg")
    def on_save(self) -> None:
        """Copy form values into config and persist them."""
        from openmythos.config import save_config
        self.cfg.llm.base_url = self.query_one("#cfg-base-url", Input).value
        self.cfg.llm.model = self.query_one("#cfg-model", Input).value
        self.cfg.llm.api_key = self.query_one("#cfg-api-key", Input).value
        try:
            self.cfg.llm.temperature = float(self.query_one("#cfg-temp", Input).value)
        except ValueError:
            pass
        try:
            self.cfg.llm.max_tokens = int(self.query_one("#cfg-max-tokens", Input).value)
        except ValueError:
            pass
        self.cfg.cve.nvd_api_key = self.query_one("#cfg-nvd-key", Input).value
        save_config(self.cfg)
        self.app.notify("Configuration saved!", severity="information")
        self.app.pop_screen()

    @on(Button.Pressed, "#btn-cancel-cfg")
    def on_cancel(self) -> None:
        """Return without saving form edits."""
        self.app.pop_screen()

    def action_go_back(self) -> None:
        """Keyboard shortcut handler for returning to the menu."""
        self.app.pop_screen()

class NodesScreen(Screen):
    """Dashboard for compromised host memories stored in RAG."""

    BINDINGS = [Binding("escape", "go_back", "Back"), Binding("r", "refresh", "Refresh")]

    def compose(self) -> ComposeResult:
        """Build the nodes list view and controls."""
        yield Header(show_clock=True)
        yield Static("NODES - Compromised Hosts", id="config-title")
        yield RichLog(id="output-log", highlight=True, markup=True)
        with Horizontal(id="nodes-controls"):
            yield Button("CLEAR ALL", id="btn-clear-nodes", classes="btn-cancel")
            yield Button("BACK", id="btn-back", classes="btn-start")
        yield Footer()

    def on_mount(self) -> None:
        """Populate the dashboard when it first appears."""
        self._update_display()

    def _update_display(self) -> None:
        """Refresh host rows from the local RAG store."""
        log = self.query_one("#output-log", RichLog)
        log.clear()
        rag = RAGStore()
        hosts = rag.get_nodes()
        if not hosts:
            log.write("[dim #444466]No compromised hosts recorded yet.\n"
                      "Run an attack and OPENMYTHOS will automatically log pwned hosts.[/]")
            return
        log.write(f"[bold #00ff41]Total: {len(hosts)} host(s) compromised[/]\n")
        for i, h in enumerate(hosts, 1):
            meta = h.get("metadata", {})
            ip = meta.get("ip", "?")
            host = meta.get("hostname", "")
            os_ = meta.get("os", "")
            acc = meta.get("access_level", "?")
            ts = meta.get("timestamp", "")[:16]
            cred = meta.get("credentials", {})
            color = {"root": "#ff2244", "SYSTEM": "#ff2244", "admin": "#ffaa00",
                     "shell": "#00ff41", "RCE": "#ff2244"}.get(acc, "#00d4ff")
            log.write(
                f" [{color}][{i:>3}] {ip:<18}[/] "
                f"[bold white]{host or '(unknown)'}[/] "
                f"[dim]{os_ or ''}[/] "
                f"[{color}]{acc}[/] "
                f"[dim #444466]{ts}[/]"
            )
            if cred:
                log.write(f" [dim #ffaa00]Creds: {cred}[/]")
            notes = h.get("content", "").split("Notes:")[-1].strip()[:120]
            if notes:
                log.write(f" [dim]{notes}[/]")

    @on(Button.Pressed, "#btn-clear-nodes")
    def on_clear(self) -> None:
        """Clear all compromised-host records."""
        RAGStore().clear(type="host")
        self.app.notify("Nodes cleared.", severity="warning")
        self._update_display()

    @on(Button.Pressed, "#btn-back")
    def on_back(self) -> None:
        """Return to the previous screen."""
        self.app.pop_screen()

    def action_go_back(self) -> None:
        """Keyboard shortcut handler for returning to the menu."""
        self.app.pop_screen()

    def action_refresh(self) -> None:
        """Keyboard shortcut handler for refreshing host data."""
        self._update_display()

class RAGScreen(Screen):
    """Browse, filter, clear, and export local RAG memories."""

    BINDINGS = [
        Binding("escape", "go_back", "Back"),
        Binding("r", "refresh", "Refresh"),
        Binding("e", "export", "Export"),
    ]

    def compose(self) -> ComposeResult:
        """Build the RAG memory manager UI."""
        yield Header(show_clock=True)
        yield Static("RAG MEMORY MANAGER", id="config-title")
        with Horizontal():
            yield Static("Filter type:", classes="form-label")
            yield Input(placeholder="all / experience / finding / credential / host / cve / tool_tip",
                        id="rag-filter", value="all")
        yield RichLog(id="output-log", highlight=True, markup=True)
        with Horizontal(id="form-buttons"):
            yield Button("Clear All", id="btn-rag-clear-all", classes="btn-cancel")
            yield Button("Clear Type", id="btn-rag-clear-type", classes="btn-cancel")
            yield Button("Export JSON", id="btn-rag-export", classes="btn-start")
            yield Button("Back", id="btn-rag-back", classes="btn-start")
        yield Footer()

    def on_mount(self) -> None:
        """Load memories when the screen appears."""
        self._update_display()

    def _update_display(self) -> None:
        """Render a filtered view of the latest memories."""
        log = self.query_one("#output-log", RichLog)
        filter_val = self.query_one("#rag-filter", Input).value.strip()
        log.clear()
        rag = RAGStore()
        counts = rag.type_counts()
        total = rag.count

        log.write(f"[bold #00ff41]Total memories: {total}[/] " +
                  " ".join(f"[#00d4ff]{k}[/]:[white]{v}[/]" for k, v in counts.items()))
        log.write("")

        type_f = None if filter_val in ("", "all") else filter_val
        mems = rag.get_all(type_filter=type_f)

        if not mems:
            log.write("[dim #444466]No memories found.[/]")
            return

        for m in mems[-50:]:
            ts = m.get("metadata", {}).get("timestamp", "")[:16]
            typ = m.get("type", "?")
            summ = m.get("summary", "")[:120]
            mid = m.get("id", "")[:8]
            color = {"host": "#ff2244", "credential": "#ffaa00", "finding": "#bf5fff",
                     "experience": "#00d4ff", "cve": "#00ff41", "tool_tip": "#ffffff"}.get(typ, "#aaaaaa")
            log.write(f" [{color}]{typ:<12}[/] [dim]{mid}[/] [dim #444466]{ts}[/] {summ}")

    @on(Input.Changed, "#rag-filter")
    def on_filter_changed(self, _: Input.Changed) -> None:
        """Live-refresh the list when the type filter changes."""
        self._update_display()

    @on(Button.Pressed, "#btn-rag-clear-all")
    def on_clear_all(self) -> None:
        """Clear every memory record."""
        RAGStore().clear()
        self.app.notify("All RAG memories cleared.", severity="warning")
        self._update_display()

    @on(Button.Pressed, "#btn-rag-clear-type")
    def on_clear_type(self) -> None:
        """Clear only the currently filtered memory type."""
        filter_val = self.query_one("#rag-filter", Input).value.strip()
        if filter_val and filter_val != "all":
            n = RAGStore().clear(type=filter_val)
            self.app.notify(f"Cleared {n} [{filter_val}] memories.", severity="warning")
        else:
            self.app.notify("Set a type filter before clearing by type.", severity="error")
        self._update_display()

    @on(Button.Pressed, "#btn-rag-export")
    def on_export(self) -> None:
        """Export memories to the default JSON path."""
        from pathlib import Path
        path = str(Path.home() / ".openmythos" / "rag_export.json")
        n = RAGStore().dump_to_file(path)
        self.app.notify(f"Exported {n} memories -> {path}", severity="information")

    @on(Button.Pressed, "#btn-rag-back")
    def on_back(self) -> None:
        """Return to the previous screen."""
        self.app.pop_screen()

    def action_go_back(self) -> None:
        """Keyboard shortcut handler for returning to the menu."""
        self.app.pop_screen()

    def action_refresh(self) -> None:
        """Keyboard shortcut handler for refreshing memories."""
        self._update_display()

    def action_export(self) -> None:
        """Keyboard shortcut handler for export."""
        self.on_export()

class OpenMythosApp(App):
    """Textual application container for OpenMythos TUI mode."""

    CSS = APP_CSS
    TITLE = "OPENMYTHOS"
    SUB_TITLE = "LLM-guided red team console"
    SCREENS = {}

    def __init__(self, cfg: AppConfig) -> None:
        """Store the app config for screens to access."""
        super().__init__()
        self.cfg = cfg

    def on_mount(self) -> None:
        """Start on the main menu."""
        self.push_screen(MainMenuScreen())

def run_tui(cfg: AppConfig) -> None:
    """Construct and run the Textual app."""
    app = OpenMythosApp(cfg)
    app.run()
