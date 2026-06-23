"""Translate model tool calls into local command execution.

The registry exposes tool schemas to the model; this module is the other half:
it receives a selected tool name plus JSON arguments, builds a concrete shell
command, streams output to the UI, and returns ``(output, success)`` to the
agent loop.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import subprocess
from pathlib import Path
from typing import Optional

from rich.console import Console

from openmythos.ui.theme import NEON_GREEN, NEON_RED, NEON_CYAN, NEON_AMBER, DIM_GREY
from openmythos.ui.panels import tool_header, tool_result_panel
from openmythos.tools.registry import get_tool_install_cmd

class ToolExecutor:
    """Execute built-in helper tools and external security tool commands."""

    def __init__(self, console: Console, cwd: Optional[str] = None) -> None:
        """Create an executor with a Rich-compatible console and working dir."""
        self.console = console
        self.cwd = cwd or str(Path.home())
        # The environment disables interactive prompts where possible so agent
        # runs do not hang waiting for package managers or keyrings.
        self._env = {
            **os.environ,
            "TERM": "xterm-256color",
            "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring",
            "PIP_NO_INPUT": "1",
        }

    async def execute(self, tool_name: str, params: dict) -> tuple[str, bool]:
        """Dispatch a tool call to either a built-in helper or shell command."""
        if tool_name == "bash":
            return await self._run_bash(
                params.get("command", ""),
                timeout=params.get("timeout", 300),
            )

        if tool_name == "read_file":
            return self._read_file(
                params.get("path", ""),
                params.get("max_bytes", 500_000),
            )

        if tool_name == "list_files":
            return self._list_files(
                params.get("directory", "."),
                params.get("extensions"),
                params.get("exclude"),
                params.get("max_files", 1000),
            )

        # Registered security tools are represented as command builders. The
        # LLM never executes shell directly unless it explicitly chooses bash.
        cmd = self._build_command(tool_name, params)
        if cmd is None:
            return f"Unknown tool: {tool_name}", False

        self.console.print(tool_header(tool_name, params))
        return await self._run_command(cmd, tool_name, timeout=params.get("timeout", 600))

    def _build_command(self, tool_name: str, params: dict) -> Optional[str]:
        """Map a tool name to its command builder.

        Builders keep command-line syntax knowledge out of prompts. If a tool
        has no custom builder, fall back to ``<tool_name> <flags>`` so simple
        tools can still run.
        """
        builders = {
            "nmap": self._build_nmap,
            "masscan": self._build_masscan,
            "rustscan": self._build_rustscan,
            "subfinder": self._build_subfinder,
            "amass": self._build_amass,
            "assetfinder": self._build_assetfinder,
            "dnsx": self._build_dnsx,
            "httpx": self._build_httpx,
            "whatweb": self._build_whatweb,
            "wafw00f": self._build_wafw00f,
            "shodan": self._build_shodan,
            "theHarvester": self._build_theharvester,
            "eyewitness": self._build_eyewitness,
            "nikto": self._build_nikto,
            "nuclei": self._build_nuclei,
            "gobuster": self._build_gobuster,
            "ffuf": self._build_ffuf,
            "feroxbuster": self._build_feroxbuster,
            "sqlmap": self._build_sqlmap,
            "ghauri": self._build_ghauri,
            "commix": self._build_commix,
            "dalfox": self._build_dalfox,
            "arjun": self._build_arjun,
            "hydra": self._build_hydra,
            "medusa": self._build_medusa,
            "hashcat": self._build_hashcat,
            "john": self._build_john,
            "crunch": self._build_crunch,
            "cewl": self._build_cewl,
            "patator": self._build_patator,
            "tshark": self._build_tshark,
            "tcpdump": self._build_tcpdump,
            "netcat": self._build_netcat,
            "socat": self._build_socat,
            "responder": self._build_responder,
            "mitm6": self._build_mitm6,
            "bettercap": self._build_bettercap,
            "arp-scan": self._build_arpscan,
            "searchsploit": self._build_searchsploit,
            "evil-winrm": self._build_evil_winrm,
            "crackmapexec": self._build_cme,
            "impacket-psexec": self._build_impacket_psexec,
            "impacket-secretsdump": self._build_impacket_secretsdump,
            "impacket-wmiexec": self._build_impacket_wmiexec,
            "impacket-smbclient": self._build_impacket_smbclient,
            "bloodhound-python": self._build_bloodhound,
            "sherlock": self._build_sherlock,
            "holehe": self._build_holehe,
            "maigret": self._build_maigret,
            "phoneinfoga": self._build_phoneinfoga,
            "social-analyzer": self._build_social_analyzer,
            "semgrep": self._build_semgrep,
            "bandit": self._build_bandit,
            "trufflehog": self._build_trufflehog,
            "gitleaks": self._build_gitleaks,
            "grype": self._build_grype,
            "syft": self._build_syft,
        }
        builder = builders.get(tool_name)
        if builder:
            return builder(params)

        flags = params.get("flags", "")
        return f"{tool_name} {flags}".strip()

    def _build_nmap(self, p: dict) -> str:
        parts = ["nmap"]
        if p.get("scan_type"):
            parts.append(f"-{p['scan_type']}")
        if p.get("ports"):
            parts.extend(["-p", p["ports"]])
        if p.get("flags"):
            parts.append(p["flags"])
        parts.append(p["target"])
        return " ".join(parts)

    def _build_masscan(self, p: dict) -> str:
        return f"masscan {p['target']} -p{p.get('ports','1-65535')} --rate={p.get('rate',10000)} {p.get('flags','')}"

    def _build_rustscan(self, p: dict) -> str:
        cmd = f"rustscan -a {p['target']}"
        if p.get("ports"):
            cmd += f" -r {p['ports']}"
        if p.get("ulimit"):
            cmd += f" --ulimit {p['ulimit']}"
        if p.get("nmap_flags"):
            cmd += f" -- {p['nmap_flags']}"
        return cmd

    def _build_subfinder(self, p: dict) -> str:
        cmd = f"subfinder -d {p['domain']}"
        if p.get("sources"):
            cmd += f" -sources {p['sources']}"
        if p.get("output"):
            cmd += f" -o {p['output']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_amass(self, p: dict) -> str:
        mode = p.get("mode", "enum")
        cmd = f"amass {mode} -d {p['domain']}"
        if p.get("output"):
            cmd += f" -o {p['output']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_assetfinder(self, p: dict) -> str:
        subs = "--subs-only" if p.get("subs_only") else ""
        return f"assetfinder {subs} {p['domain']}".strip()

    def _build_dnsx(self, p: dict) -> str:
        cmd = "dnsx"
        if p.get("domains_file"):
            cmd += f" -l {p['domains_file']}"
        if p.get("wordlist"):
            cmd += f" -w {p['wordlist']}"
        if p.get("record_type"):
            cmd += f" -{p['record_type'].lower()}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_httpx(self, p: dict) -> str:
        target = p.get("targets", "")
        flag = "-l" if Path(target).exists() else "-u"
        cmd = f"httpx {flag} {target}"
        if p.get("ports"):
            cmd += f" -ports {p['ports']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_whatweb(self, p: dict) -> str:
        agg = p.get("aggression", 1)
        return f"whatweb -a {agg} {p.get('flags','')} {p['target']}".strip()

    def _build_wafw00f(self, p: dict) -> str:
        agg = "--findall" if p.get("all_waf") else ""
        out = f"-o {p['output']}" if p.get("output") else ""
        return f"wafw00f {agg} {out} {p.get('flags','')} {p['target']}".strip()

    def _build_shodan(self, p: dict) -> str:
        qtype = p.get("type", "search")
        if qtype == "host":
            return f"shodan host {p.get('ip', p.get('query',''))}"
        limit = p.get("limit", 10)
        return f"shodan {qtype} --limit {limit} {p.get('fields','')} {p['query']}".strip()

    def _build_theharvester(self, p: dict) -> str:
        cmd = f"theHarvester -d {p['domain']} -l {p.get('limit',200)}"
        if p.get("sources"):
            cmd += f" -b {p['sources']}"
        if p.get("output"):
            cmd += f" -f {p['output']}"
        return cmd.strip()

    def _build_eyewitness(self, p: dict) -> str:
        cmd = "eyewitness"
        if p.get("url"):
            cmd += f" --single {p['url']}"
        elif p.get("targets_file"):
            cmd += f" --file {p['targets_file']}"
        cmd += f" --web --timeout {p.get('timeout',15)} -d {p.get('output','eyewitness_out')}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_nikto(self, p: dict) -> str:
        host = p["host"]
        ssl = "-ssl" if p.get("ssl") else ""
        port = f"-p {p['port']}" if p.get("port") else ""
        out = f"-o {p['output']}" if p.get("output") else ""
        return f"nikto -h {host} {port} {ssl} {out} {p.get('flags','')}".strip()

    def _build_nuclei(self, p: dict) -> str:
        target = p["target"]
        flag = "-l" if Path(target).exists() else "-u"
        cmd = f"nuclei {flag} {target}"
        if p.get("templates"):
            cmd += f" -t {p['templates']}"
        if p.get("severity"):
            cmd += f" -severity {p['severity']}"
        if p.get("rate_limit"):
            cmd += f" -rate-limit {p['rate_limit']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_gobuster(self, p: dict) -> str:
        cmd = f"gobuster {p['mode']}"
        if p.get("url"):
            cmd += f" -u {p['url']}"
        if p.get("domain"):
            cmd += f" -d {p['domain']}"
        cmd += f" -w {p['wordlist']}"
        if p.get("extensions"):
            cmd += f" -x {p['extensions']}"
        if p.get("threads"):
            cmd += f" -t {p['threads']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_ffuf(self, p: dict) -> str:
        cmd = f"ffuf -u {p['url']} -w {p['wordlist']}"
        if p.get("method"):
            cmd += f" -X {p['method']}"
        if p.get("data"):
            cmd += f" -d '{p['data']}'"
        if p.get("match_codes"):
            cmd += f" -mc {p['match_codes']}"
        if p.get("filter_codes"):
            cmd += f" -fc {p['filter_codes']}"
        if p.get("threads"):
            cmd += f" -t {p['threads']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_feroxbuster(self, p: dict) -> str:
        cmd = f"feroxbuster -u {p['url']}"
        if p.get("wordlist"):
            cmd += f" -w {p['wordlist']}"
        if p.get("extensions"):
            cmd += f" -x {p['extensions']}"
        if p.get("depth"):
            cmd += f" -d {p['depth']}"
        if p.get("threads"):
            cmd += f" -t {p['threads']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_sqlmap(self, p: dict) -> str:
        cmd = f"sqlmap -u {p['url']} --batch"
        if p.get("data"):
            cmd += f" --data='{p['data']}'"
        if p.get("cookie"):
            cmd += f" --cookie='{p['cookie']}'"
        if p.get("dbs"):
            cmd += " --dbs"
        if p.get("tables"):
            cmd += " --tables"
        if p.get("dump"):
            cmd += " --dump"
        if p.get("dump_all"):
            cmd += " --dump-all"
        if p.get("dbms"):
            cmd += f" --dbms={p['dbms']}"
        if p.get("technique"):
            cmd += f" --technique={p['technique']}"
        if p.get("level"):
            cmd += f" --level={p['level']}"
        if p.get("risk"):
            cmd += f" --risk={p['risk']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_ghauri(self, p: dict) -> str:
        cmd = f"ghauri -u {p['url']} --batch"
        if p.get("data"):
            cmd += f" --data='{p['data']}'"
        if p.get("cookie"):
            cmd += f" --cookie='{p['cookie']}'"
        if p.get("dbs"):
            cmd += " --dbs"
        if p.get("tables"):
            cmd += " --tables"
        if p.get("dump"):
            cmd += " --dump"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_commix(self, p: dict) -> str:
        cmd = f"commix -u {p['url']} --batch"
        if p.get("data"):
            cmd += f" --data='{p['data']}'"
        if p.get("cookie"):
            cmd += f" --cookie='{p['cookie']}'"
        if p.get("technique"):
            cmd += f" --technique={p['technique']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_dalfox(self, p: dict) -> str:
        return f"dalfox {p['mode']} {p['target']} {p.get('flags','')}".strip()

    def _build_arjun(self, p: dict) -> str:
        cmd = f"arjun -u {p['url']}"
        if p.get("method"):
            cmd += f" -m {p['method']}"
        if p.get("output"):
            cmd += f" -oJ {p['output']}"
        return cmd.strip()

    def _build_hydra(self, p: dict) -> str:
        cmd = f"hydra {p['target']} {p['service']}"
        if p.get("username"):
            cmd += f" -l {p['username']}"
        if p.get("password"):
            cmd += f" -P {p['password']}"
        if p.get("port"):
            cmd += f" -s {p['port']}"
        if p.get("threads"):
            cmd += f" -t {p['threads']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_medusa(self, p: dict) -> str:
        cmd = f"medusa -h {p['target']} -M {p['module']}"
        if p.get("username"):
            cmd += f" -u {p['username']}"
        if p.get("password"):
            cmd += f" -P {p['password']}"
        if p.get("threads"):
            cmd += f" -t {p['threads']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_hashcat(self, p: dict) -> str:
        cmd = f"hashcat -m {p['hash_type']} -a {p.get('attack_mode',0)} {p['hash_file']}"
        if p.get("wordlist"):
            cmd += f" {p['wordlist']}"
        if p.get("mask"):
            cmd += f" {p['mask']}"
        if p.get("rules"):
            cmd += f" -r {p['rules']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_john(self, p: dict) -> str:
        cmd = f"john {p['hash_file']}"
        if p.get("wordlist"):
            cmd += f" --wordlist={p['wordlist']}"
        if p.get("format"):
            cmd += f" --format={p['format']}"
        if p.get("rules"):
            cmd += f" --rules={p['rules']}"
        if p.get("show"):
            cmd += " --show"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_crunch(self, p: dict) -> str:
        cmd = f"crunch {p['min_len']} {p['max_len']}"
        if p.get("charset"):
            cmd += f" {p['charset']}"
        if p.get("pattern"):
            cmd += f" -t {p['pattern']}"
        if p.get("output"):
            cmd += f" -o {p['output']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_cewl(self, p: dict) -> str:
        cmd = f"cewl {p['url']} -d {p.get('depth',2)} -m {p.get('min_word_length',6)}"
        if p.get("with_numbers"):
            cmd += " --with-numbers"
        if p.get("output"):
            cmd += f" -w {p['output']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_patator(self, p: dict) -> str:
        cmd = f"patator {p['module']}"
        if p.get("host"):
            cmd += f" host={p['host']}"
        if p.get("payloads"):
            cmd += f" {p['payloads']}"
        if p.get("filter"):
            cmd += f" -x ignore:{p['filter']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_tshark(self, p: dict) -> str:
        cmd = "tshark"
        if p.get("interface"):
            cmd += f" -i {p['interface']}"
        if p.get("capture_filter"):
            cmd += f" -f '{p['capture_filter']}'"
        if p.get("display_filter"):
            cmd += f" -Y '{p['display_filter']}'"
        if p.get("count"):
            cmd += f" -c {p['count']}"
        if p.get("duration"):
            cmd += f" -a duration:{p['duration']}"
        if p.get("read_file"):
            cmd += f" -r {p['read_file']}"
        if p.get("output"):
            cmd += f" -w {p['output']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_tcpdump(self, p: dict) -> str:
        cmd = "tcpdump"
        if p.get("interface"):
            cmd += f" -i {p['interface']}"
        if p.get("filter"):
            cmd += f" '{p['filter']}'"
        if p.get("count"):
            cmd += f" -c {p['count']}"
        if p.get("write"):
            cmd += f" -w {p['write']}"
        if p.get("read"):
            cmd += f" -r {p['read']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_netcat(self, p: dict) -> str:
        mode = p.get("mode", "connect")
        udp = "-u" if p.get("udp") else ""
        if mode == "listen":
            return f"nc {udp} -lvnp {p['port']} {p.get('flags','')}".strip()
        return f"nc {udp} {p.get('host','')} {p['port']} {p.get('flags','')}".strip()

    def _build_socat(self, p: dict) -> str:
        return f"socat {p.get('flags','')} {p['address1']} {p['address2']}".strip()

    def _build_responder(self, p: dict) -> str:
        cmd = f"responder -I {p['interface']}"
        if p.get("lm"):
            cmd += " --lm"
        if p.get("analyze"):
            cmd += " -A"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_mitm6(self, p: dict) -> str:
        cmd = f"mitm6 -i {p['interface']}"
        if p.get("domain"):
            cmd += f" -d {p['domain']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_bettercap(self, p: dict) -> str:
        cmd = f"bettercap -iface {p['interface']}"
        if p.get("caplet"):
            cmd += f" -caplet {p['caplet']}"
        if p.get("command"):
            cmd += f" -eval '{p['command']}'"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_arpscan(self, p: dict) -> str:
        if p.get("localnet"):
            return f"arp-scan --localnet {p.get('flags','')}".strip()
        return f"arp-scan {p.get('target','')} {p.get('flags','')}".strip()

    def _build_searchsploit(self, p: dict) -> str:
        if p.get("examine"):
            return f"searchsploit -x {p['examine']} {p.get('flags','')}".strip()
        return f"searchsploit {p.get('flags','')} {p['query']}".strip()

    def _build_evil_winrm(self, p: dict) -> str:
        cmd = f"evil-winrm -i {p['host']} -u {p['username']}"
        if p.get("password"):
            cmd += f" -p '{p['password']}'"
        if p.get("hash"):
            cmd += f" -H {p['hash']}"
        if p.get("ssl"):
            cmd += " -S"
        if p.get("command"):
            cmd += f" -c '{p['command']}'"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_cme(self, p: dict) -> str:
        cmd = f"crackmapexec {p['service']} {p['target']}"
        if p.get("username"):
            cmd += f" -u {p['username']}"
        if p.get("password"):
            cmd += f" -p {p['password']}"
        if p.get("hash"):
            cmd += f" -H {p['hash']}"
        if p.get("command"):
            cmd += f" -x '{p['command']}'"
        if p.get("module"):
            cmd += f" -M {p['module']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_impacket_psexec(self, p: dict) -> str:
        creds = self._impacket_creds(p)
        cmd = p.get("command", "cmd.exe")
        return f"impacket-psexec {creds}@{p['target']} '{cmd}' {p.get('flags','')}".strip()

    def _build_impacket_secretsdump(self, p: dict) -> str:
        return f"impacket-secretsdump {p['target']} {p.get('flags','')}".strip()

    def _build_impacket_wmiexec(self, p: dict) -> str:
        creds = self._impacket_creds(p)
        cmd = p.get("command", "")
        return f"impacket-wmiexec {creds}@{p['target']} '{cmd}' {p.get('flags','')}".strip()

    def _build_impacket_smbclient(self, p: dict) -> str:
        creds = self._impacket_creds(p)
        return f"impacket-smbclient {creds}@{p['target']} {p.get('flags','')}".strip()

    def _impacket_creds(self, p: dict) -> str:
        domain = p.get("domain", "")
        user = p.get("username", "")
        pw = p.get("password", "")
        if domain:
            return f"{domain}/{user}:{pw}" if pw else f"{domain}/{user}"
        return f"{user}:{pw}" if pw else user

    def _build_bloodhound(self, p: dict) -> str:
        cmd = f"bloodhound-python -d {p['domain']} -u {p['username']}"
        if p.get("password"):
            cmd += f" -p '{p['password']}'"
        if p.get("hash"):
            cmd += f" --hashes {p['hash']}"
        if p.get("dc"):
            cmd += f" -dc {p['dc']}"
        col = p.get("collection_method", "All")
        cmd += f" -c {col}"
        if p.get("dns_tcp"):
            cmd += " --dns-tcp"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_sherlock(self, p: dict) -> str:
        out = f"--output {p['output']}" if p.get("output") else ""
        return f"sherlock {p['username']} {out} {p.get('flags','')}".strip()

    def _build_holehe(self, p: dict) -> str:
        only = "--only-used" if p.get("only_used") else ""
        return f"holehe {p['email']} {only} {p.get('flags','')}".strip()

    def _build_maigret(self, p: dict) -> str:
        cmd = f"maigret {p['username']}"
        if p.get("report_type"):
            cmd += f" --{p['report_type']}"
        if p.get("output"):
            cmd += f" -P {p['output']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_phoneinfoga(self, p: dict) -> str:
        cmd = f"phoneinfoga scan -n {p['number']}"
        if p.get("scanner"):
            cmd += f" -s {p['scanner']}"
        return cmd.strip()

    def _build_social_analyzer(self, p: dict) -> str:
        cmd = f"social-analyzer --username {p['username']}"
        if p.get("mode"):
            cmd += f" --mode {p['mode']}"
        return cmd.strip()

    def _build_semgrep(self, p: dict) -> str:
        cfg = p.get("config", "auto")
        cmd = f"semgrep --config {cfg} {p['targets']}"
        if p.get("severity"):
            cmd += f" --severity {p['severity']}"
        if p.get("exclude"):
            cmd += f" --exclude {p['exclude']}"
        fmt = p.get("output_format", "text")
        if fmt != "text":
            cmd += f" --{fmt}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_bandit(self, p: dict) -> str:
        cmd = f"bandit {p['target']}"
        if p.get("recursive"):
            cmd += " -r"
        if p.get("level"):
            cmd += f" -l {'l' * (p['level'] if isinstance(p['level'], int) else 1)}"
        fmt = p.get("output_format", "txt")
        if fmt != "txt":
            cmd += f" -f {fmt}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_trufflehog(self, p: dict) -> str:
        src = p.get("source_type", "filesystem")
        url = p.get("path_or_url", ".")
        cmd = f"trufflehog {src} {url}"
        if p.get("only_verified"):
            cmd += " --only-verified"
        if p.get("output_format") == "json":
            cmd += " --json"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_gitleaks(self, p: dict) -> str:
        cmd = f"gitleaks detect --source {p['source']}"
        if p.get("report_format"):
            cmd += f" --report-format {p['report_format']}"
        if p.get("report_path"):
            cmd += f" --report-path {p['report_path']}"
        if p.get("config"):
            cmd += f" --config {p['config']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_grype(self, p: dict) -> str:
        cmd = f"grype {p['target']}"
        if p.get("output"):
            cmd += f" -o {p['output']}"
        if p.get("severity"):
            cmd += f" --fail-on {p['severity']}"
        cmd += f" {p.get('flags','')}"
        return cmd.strip()

    def _build_syft(self, p: dict) -> str:
        fmt = p.get("output_format", "syft-json")
        return f"syft {p['target']} -o {fmt} {p.get('flags','')}".strip()

    async def _run_bash(self, command: str, timeout: int = 300) -> tuple[str, bool]:
        """Run a shell command, stream output live, and capture it for the LLM."""
        self.console.print(
            f"\n[bold #00d4ff]$ [/][italic #ffaa00]{command}[/]\n"
        )
        try:
            proc = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=self._env,
                cwd=self.cwd,
            )
            lines: list[str] = []
            # Streaming line-by-line gives the TUI/CLI feedback during long
            # scans while still preserving the full transcript for memory.
            async for raw in proc.stdout:
                line = raw.decode("utf-8", errors="replace")
                lines.append(line)
                self.console.print(line, end="", highlight=False)
            await asyncio.wait_for(proc.wait(), timeout=timeout)
            output = "".join(lines)
            success = proc.returncode == 0
            return output, success
        except asyncio.TimeoutError:
            msg = f"[TIMEOUT after {timeout}s]"
            self.console.print(f"[bold red]{msg}[/]")
            return msg, False
        except Exception as exc:
            msg = f"[ERROR: {exc}]"
            self.console.print(f"[bold red]{msg}[/]")
            return msg, False

    async def _run_command(self, cmd: str, tool_name: str, timeout: int = 600) -> tuple[str, bool]:
        """Run a built command and retry after installing a missing tool."""
        output, success = await self._run_bash(cmd, timeout=timeout)

        if not success and ("not found" in output or "command not found" in output.lower()):
            # Install hints come from the registry. This keeps dependency
            # bootstrap close to the tool catalog instead of hard-coding it
            # inside every command builder.
            install_cmd = get_tool_install_cmd(tool_name)
            if install_cmd and install_cmd != "Built-in" and not install_cmd.startswith("#"):
                self.console.print(
                    f"[bold {NEON_AMBER}] {tool_name} not found attempting install...[/]"
                )
                _, inst_ok = await self._run_bash(install_cmd, timeout=180)
                if inst_ok:
                    self.console.print(f"[bold {NEON_GREEN}] Installed {tool_name} retrying...[/]")
                    output, success = await self._run_bash(cmd, timeout=timeout)

        self.console.print(
            tool_result_panel(tool_name, output[:6000], success=success)
        )
        return output, success

    def _read_file(self, path: str, max_bytes: int = 500_000) -> tuple[str, bool]:
        """Read a file as UTF-8-ish text with a hard byte limit."""
        try:
            p = Path(path)
            if not p.exists():
                return f"File not found: {path}", False
            size = p.stat().st_size
            with open(p, "rb") as f:
                raw = f.read(max_bytes)
                text = raw.decode("utf-8", errors="replace")
            if size > max_bytes:
                text += f"\n\n[... truncated file is {size:,} bytes total ...]"
            return text, True
        except Exception as exc:
            return f"Error reading {path}: {exc}", False

    def _list_files(
        self,
        directory: str,
        extensions: list[str] | None = None,
        exclude: list[str] | None = None,
        max_files: int = 1000,
    ) -> tuple[str, bool]:
        """Recursively list files with optional extension and directory filters."""
        try:
            root = Path(directory)
            exts = set(e if e.startswith(".") else f".{e}" for e in (extensions or []))
            excl = set(exclude or ["node_modules", ".git", "__pycache__", "vendor", ".venv", "dist", "build"])
            files: list[str] = []
            for p in root.rglob("*"):
                if p.is_file():
                    if any(part in excl for part in p.parts):
                        continue
                    if exts and p.suffix not in exts:
                        continue
                    files.append(str(p))
                    if len(files) >= max_files:
                        break
            result = "\n".join(sorted(files))
            return f"Found {len(files)} files:\n{result}", True
        except Exception as exc:
            return f"Error listing {directory}: {exc}", False
