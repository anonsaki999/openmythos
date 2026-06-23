"""Tool catalog and OpenAI function schemas.

The registry is intentionally declarative: each external security tool is
described once with a name, install hint, parameter schema, and category. The
router/agent layer consumes only the schemas, while ``ToolExecutor`` turns the
selected tool name and parameters into shell commands.
"""

from __future__ import annotations

from typing import Any

def _tool(
    name: str,
    description: str,
    install: str,
    parameters: dict,
    required: list[str] | None = None,
) -> dict:
    """Create one registry entry with an OpenAI-compatible function schema."""
    return {
        "name": name,
        "description": description,
        "install": install,
        "schema": {
            "type": "function",
            "function": {
                "name": name,
                "description": description,
                "parameters": {
                    "type": "object",
                    "properties": parameters,
                    "required": required or [],
                },
            },
        },
    }

def _str(desc: str, enum: list[str] | None = None) -> dict:
    """Build a string parameter schema, optionally constrained to enum values."""
    d: dict[str, Any] = {"type": "string", "description": desc}
    if enum:
        d["enum"] = enum
    return d

def _int(desc: str, default: int | None = None) -> dict:
    """Build an integer parameter schema with an optional default."""
    d: dict[str, Any] = {"type": "integer", "description": desc}
    if default is not None:
        d["default"] = default
    return d

def _bool(desc: str) -> dict:
    """Build a boolean parameter schema."""
    return {"type": "boolean", "description": desc}

def _arr(desc: str) -> dict:
    """Build an array-of-strings parameter schema."""
    return {"type": "array", "items": {"type": "string"}, "description": desc}

CATEGORY_DESCRIPTIONS: dict[str, str] = {
    "recon": "Reconnaissance, subdomain enumeration, port/service scanning, fingerprinting, infrastructure OSINT",
    "web": "Web application attacks: SQL injection, XSS, SSRF, fuzzing, API abuse, WAF bypass, content discovery",
    "exploit": "Exploitation frameworks, CVE exploitation, RCE, privilege escalation, service exploits",
    "password": "Credential attacks: brute force, hash cracking, wordlist generation, credential stuffing",
    "network": "Network-layer attacks: MITM, packet capture, ARP spoofing, protocol exploitation, lateral movement",
    "post_exploit": "Post-exploitation: persistence, pivoting, data exfiltration, C2 communication, AD enumeration",
    "osint": "Open-source intelligence on people, email addresses, social media, phone numbers, leaked credentials",
    "code_audit": "Source code and dependency vulnerability analysis, secret scanning, static analysis",
}

_RECON: list[dict] = [
    _tool("nmap", "Network exploration and security auditing port scanning, OS/service detection",
          "sudo apt install nmap -y",
          {"target": _str("Target IP, hostname, CIDR, or range"),
           "ports": _str("Port specification e.g. 1-65535, 80,443, T:22"),
           "scan_type": _str("Scan type", enum=["SV", "sS", "sU", "sA", "sN", "sX", "O", "A", "sC"]),
           "flags": _str("Extra nmap flags e.g. --script vuln -T4 --open"),
           "output_format": _str("Output format", enum=["normal", "xml", "grepable", "json"])},
          ["target"]),

    _tool("masscan", "Extremely fast TCP port scanner scans the entire Internet in under 6 minutes",
          "sudo apt install masscan -y",
          {"target": _str("Target IP range or CIDR"),
           "ports": _str("Ports to scan e.g. 0-65535"),
           "rate": _int("Packets per second", default=10000),
           "flags": _str("Extra flags")},
          ["target", "ports"]),

    _tool("rustscan", "Ultra-fast port scanner (Rust) finds open ports then hands off to nmap",
          "cargo install rustscan || docker pull rustscan/rustscan",
          {"target": _str("Target IP or hostname"),
           "ports": _str("Ports range e.g. 1-65535"),
           "ulimit": _int("ulimit for open files", default=5000),
           "nmap_flags": _str("Flags to pass to nmap after discovery")},
          ["target"]),

    _tool("subfinder", "Passive subdomain enumeration using multiple sources",
          "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
          {"domain": _str("Target domain"),
           "sources": _str("Comma-separated sources e.g. crtsh,virustotal,shodan"),
           "resolvers": _str("Custom resolvers file path"),
           "output": _str("Output file path"),
           "flags": _str("Extra flags e.g. -silent -json")},
          ["domain"]),

    _tool("amass", "In-depth attack surface mapping and asset discovery",
          "go install github.com/owasp-amass/amass/v4/...@latest",
          {"domain": _str("Target domain"),
           "mode": _str("Operation mode", enum=["enum", "intel", "db", "viz", "track"]),
           "config": _str("Config file path"),
           "output": _str("Output file"),
           "flags": _str("Extra flags e.g. -passive -brute -w wordlist.txt")},
          ["domain"]),

    _tool("assetfinder", "Find domains and subdomains related to a given domain",
          "go install github.com/tomnomnom/assetfinder@latest",
          {"domain": _str("Target domain"),
           "subs_only": _bool("Only return subdomains of the target domain")},
          ["domain"]),

    _tool("dnsx", "Multi-purpose DNS toolkit brute-forcing, resolving, wildcard detection",
          "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
          {"domains_file": _str("File containing domains to resolve"),
           "wordlist": _str("Wordlist for DNS brute-forcing"),
           "resolvers": _str("Resolvers file"),
           "record_type": _str("DNS record type", enum=["A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR"]),
           "flags": _str("Extra flags e.g. -resp -wd -silent")},
          []),

    _tool("httpx", "Fast multi-purpose HTTP toolkit probes status codes, titles, tech, etc.",
          "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
          {"targets": _str("Target URL, IP, or path to file with targets"),
           "ports": _str("Ports to probe e.g. 80,443,8080,8443"),
           "flags": _str("Extra flags e.g. -title -status-code -tech-detect -follow-redirects -json")},
          ["targets"]),

    _tool("whatweb", "Web technology fingerprinting CMS, frameworks, server versions, etc.",
          "sudo apt install whatweb -y || gem install whatweb",
          {"target": _str("Target URL or IP"),
           "aggression": _int("Aggression level 1-4", default=1),
           "user_agent": _str("Custom User-Agent string"),
           "flags": _str("Extra flags e.g. --log-json=out.json")},
          ["target"]),

    _tool("wafw00f", "Web Application Firewall (WAF) detection and fingerprinting",
          "pip install wafw00f",
          {"target": _str("Target URL"),
           "all_waf": _bool("Check for all WAFs (do not stop at first match)"),
           "output": _str("Output file"),
           "flags": _str("Extra flags")},
          ["target"]),

    _tool("shodan", "Shodan search engine CLI find internet-exposed services",
          "pip install shodan && shodan init <API_KEY>",
          {"query": _str("Shodan search query e.g. 'apache country:US port:8080'"),
           "type": _str("Query type", enum=["search", "host", "count", "honeyscore", "myip"]),
           "ip": _str("IP address for host lookup"),
           "limit": _int("Maximum results", default=10),
           "fields": _str("Fields to display e.g. ip_str,port,org,hostnames")},
          ["query"]),

    _tool("theHarvester", "Email, subdomain, host, and employee name OSINT from public sources",
          "pip install theHarvester",
          {"domain": _str("Target domain"),
           "sources": _str("Sources e.g. google,bing,linkedin,twitter,dnsdumpster"),
           "limit": _int("Maximum results per source", default=200),
           "output": _str("Output file (html/xml)"),
           "flags": _str("Extra flags")},
          ["domain"]),

    _tool("eyewitness", "Takes screenshots of web services and reports interesting findings",
          "pip install eyewitness || apt install eyewitness",
          {"targets_file": _str("File containing URLs to screenshot"),
           "url": _str("Single URL to screenshot"),
           "timeout": _int("Timeout per page", default=15),
           "output": _str("Output directory"),
           "flags": _str("Extra flags e.g. --web --rdp --vnc")},
          []),

    _tool("censys", "Censys search query internet-wide scan data",
          "pip install censys",
          {"query": _str("Censys search query"),
           "index": _str("Search index", enum=["hosts", "certificates", "view"]),
           "fields": _str("Comma-separated fields to return"),
           "max_records": _int("Maximum records", default=10)},
          ["query"]),

    _tool("recon-ng", "Full-featured web reconnaissance framework",
          "pip install recon-ng",
          {"workspace": _str("Workspace name"),
           "module": _str("Module to load e.g. recon/domains-hosts/bing_domain_web"),
           "source": _str("Source value for the module"),
           "command": _str("Recon-ng command to run directly")},
          []),
]

_WEB: list[dict] = [
    _tool("nikto", "Web server scanner checks for dangerous files, outdated software, misconfigurations",
          "sudo apt install nikto -y",
          {"host": _str("Target host/URL"),
           "port": _int("Port number", default=80),
           "ssl": _bool("Force SSL/HTTPS"),
           "output": _str("Output file"),
           "plugins": _str("Plugins to run e.g. headers,robots"),
           "flags": _str("Extra flags e.g. -Tuning 9 -timeout 10")},
          ["host"]),

    _tool("nuclei", "Template-based vulnerability scanner with 9000+ templates",
          "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && nuclei -update-templates",
          {"target": _str("Target URL or IP (or file with targets)"),
           "templates": _str("Template path or tag e.g. cves,exposures,vulnerabilities"),
           "severity": _str("Severity filter", enum=["critical", "high", "medium", "low", "info"]),
           "exclude": _str("Exclude tags or templates"),
           "rate_limit": _int("Requests per second", default=150),
           "flags": _str("Extra flags e.g. -json -silent -follow-redirects")},
          ["target"]),

    _tool("gobuster", "Directory/file/DNS/vhost brute-forcer",
          "go install github.com/OJ/gobuster/v3@latest",
          {"mode": _str("Mode", enum=["dir", "dns", "vhost", "s3", "gcs", "fuzz"]),
           "url": _str("Target URL (for dir/vhost mode)"),
           "domain": _str("Target domain (for dns mode)"),
           "wordlist": _str("Path to wordlist"),
           "extensions": _str("File extensions to search e.g. php,html,js,txt"),
           "threads": _int("Number of threads", default=50),
           "flags": _str("Extra flags e.g. -k --no-error -q")},
          ["mode", "wordlist"]),

    _tool("ffuf", "Fast web fuzzer content discovery, parameter fuzzing, vhost fuzzing",
          "go install github.com/ffuf/ffuf/v2@latest",
          {"url": _str("URL with FUZZ keyword e.g. https://target.com/FUZZ"),
           "wordlist": _str("Wordlist path (can be local or URL)"),
           "method": _str("HTTP method", enum=["GET", "POST", "PUT", "DELETE", "PATCH"]),
           "data": _str("POST data with FUZZ keyword"),
           "headers": _str("Headers e.g. 'Authorization: Bearer TOKEN'"),
           "match_codes": _str("Match HTTP status codes e.g. 200,301"),
           "filter_codes": _str("Filter out status codes e.g. 404,403"),
           "filter_size": _int("Filter by response size"),
           "threads": _int("Number of threads", default=100),
           "flags": _str("Extra flags e.g. -c -v -json")},
          ["url", "wordlist"]),

    _tool("feroxbuster", "Fast, simple, recursive content discovery tool in Rust",
          "cargo install feroxbuster || wget https://github.com/epi052/feroxbuster/releases/latest/download/feroxbuster && chmod +x feroxbuster",
          {"url": _str("Target URL"),
           "wordlist": _str("Wordlist path"),
           "extensions": _str("Extensions to add e.g. php,html,js"),
           "depth": _int("Recursion depth", default=4),
           "threads": _int("Threads", default=50),
           "status_codes": _str("Status codes to include e.g. 200,301,302"),
           "flags": _str("Extra flags e.g. --quiet --json --auto-bail")},
          ["url"]),

    _tool("wfuzz", "Web application fuzzer",
          "pip install wfuzz",
          {"url": _str("URL with FUZZ keyword"),
           "wordlist": _str("Wordlist file(s) e.g. -w /path/list.txt"),
           "hide_code": _str("Hide responses with these HTTP codes e.g. 404"),
           "data": _str("POST data"),
           "cookies": _str("Cookies string"),
           "threads": _int("Threads", default=10),
           "flags": _str("Extra flags e.g. -v --hh 0 -R 2")},
          ["url", "wordlist"]),

    _tool("sqlmap", "Automatic SQL injection and database takeover tool",
          "pip install sqlmap || sudo apt install sqlmap -y",
          {"url": _str("Target URL e.g. http://target.com/page?id=1"),
           "data": _str("POST data string"),
           "cookie": _str("HTTP Cookie header value"),
           "headers": _str("Extra headers e.g. 'X-Forwarded-For: 127.0.0.1'"),
           "dbs": _bool("Enumerate databases"),
           "tables": _bool("Enumerate tables"),
           "dump": _bool("Dump table entries"),
           "dump_all": _bool("Dump all databases"),
           "dbms": _str("Force DBMS", enum=["MySQL", "PostgreSQL", "MSSQLServer", "Oracle", "SQLite"]),
           "technique": _str("SQLi technique(s) e.g. BEUSTQ"),
           "level": _int("Test level 1-5", default=1),
           "risk": _int("Risk level 1-3", default=1),
           "batch": _bool("Never ask for user input"),
           "flags": _str("Extra flags e.g. --random-agent --tor --dbs")},
          ["url"]),

    _tool("ghauri", "Advanced SQL injection tool more evasive than sqlmap",
          "pip install ghauri",
          {"url": _str("Target URL with parameter"),
           "data": _str("POST data"),
           "cookie": _str("Cookie header"),
           "dbms": _str("Target DBMS"),
           "dbs": _bool("List databases"),
           "tables": _bool("List tables"),
           "dump": _bool("Dump data"),
           "flags": _str("Extra flags")},
          ["url"]),

    _tool("commix", "Automated command injection and exploitation tool",
          "pip install commix || sudo apt install commix -y",
          {"url": _str("Target URL with GET parameter"),
           "data": _str("POST data"),
           "cookie": _str("HTTP Cookie"),
           "technique": _str("Technique", enum=["classic", "timebased", "filbased"]),
           "level": _int("Level 1-3", default=1),
           "flags": _str("Extra flags e.g. --batch --flush-session")},
          ["url"]),

    _tool("tplmap", "Server-Side Template Injection (SSTI) detection and exploitation",
          "git clone https://github.com/epinna/tplmap && cd tplmap && pip install -r requirements.txt",
          {"url": _str("Target URL"),
           "data": _str("POST data with injection marker *"),
           "engine": _str("Template engine hint e.g. Jinja2,Mako,Twig"),
           "flags": _str("Extra flags e.g. --os-shell --os-cmd 'id'")},
          ["url"]),

    _tool("dalfox", "Powerful XSS scanner and parameter analysis tool",
          "go install github.com/hahwul/dalfox/v2@latest",
          {"mode": _str("Scan mode", enum=["url", "pipe", "file", "server", "sxss"]),
           "target": _str("Target URL"),
           "cookie": _str("Cookie header"),
           "header": _str("Custom HTTP header"),
           "blind_xss": _str("Blind XSS callback URL"),
           "flags": _str("Extra flags e.g. --skip-bav --ignore-return 404,403")},
          ["mode", "target"]),

    _tool("xsstrike", "Advanced XSS detection suite with DOM scanner and crawler",
          "git clone https://github.com/s0md3v/XSStrike && pip install -r XSStrike/requirements.txt",
          {"url": _str("Target URL"),
           "data": _str("POST data"),
           "crawl": _bool("Crawl the target"),
           "blind": _bool("Enable blind XSS mode"),
           "fuzzer": _bool("Use fuzzer"),
           "flags": _str("Extra flags e.g. --skip-dom --timeout 10")},
          ["url"]),

    _tool("arjun", "HTTP parameter discovery tool finds hidden GET/POST parameters",
          "pip install arjun",
          {"url": _str("Target URL"),
           "method": _str("HTTP method", enum=["GET", "POST", "JSON", "XML"]),
           "wordlist": _str("Custom wordlist path"),
           "output": _str("Output file"),
           "flags": _str("Extra flags e.g. -t 10 --passive")},
          ["url"]),

    _tool("corscanner", "CORS misconfiguration scanner",
          "pip install corscanner",
          {"url": _str("Target URL or file with URLs"),
           "headers": _str("Custom headers"),
           "threads": _int("Threads", default=10),
           "flags": _str("Extra flags")},
          ["url"]),

    _tool("awvs", "Acunetix Web Vulnerability Scanner REST API integration",
          "awvs_install_placeholder",
          {"target_url": _str("Target URL to add and scan"),
           "scan_type": _str("Scan type", enum=["FullScan", "HighRiskVulnerabilities", "XSSVulnerabilities", "SQLInjectionVulnerabilities", "WeakPasswords"]),
           "api_key": _str("AWVS API key"),
           "api_url": _str("AWVS API base URL e.g. https://localhost:3443")},
          ["target_url", "api_key"]),

    _tool("zaproxy", "OWASP ZAP the world's most widely used web security scanner",
          "sudo apt install zaproxy -y || snap install zaproxy",
          {"target": _str("Target URL"),
           "api_key": _str("ZAP API key"),
           "zap_port": _int("ZAP proxy port", default=8080),
           "scan_type": _str("Scan type", enum=["spider", "active", "passive", "ajax_spider"]),
           "flags": _str("Extra ZAP CLI flags")},
          ["target"]),
]

_EXPLOIT: list[dict] = [
    _tool("metasploit", "The world's most used penetration testing framework",
          "sudo apt install metasploit-framework -y || curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall && chmod 755 msfinstall && ./msfinstall",
          {"module": _str("Metasploit module path e.g. exploit/multi/handler"),
           "payload": _str("Payload e.g. windows/x64/meterpreter/reverse_tcp"),
           "options": _str("Module options as KEY=VALUE pairs, comma-separated e.g. RHOSTS=10.0.0.1,RPORT=445"),
           "lhost": _str("Local host for reverse connections"),
           "lport": _int("Local port for reverse connections", default=4444),
           "command": _str("Raw msfconsole command to execute"),
           "flags": _str("Extra flags")},
          []),

    _tool("searchsploit", "Search ExploitDB for known exploits",
          "sudo apt install exploitdb -y",
          {"query": _str("Search query e.g. 'Apache 2.4' or 'CVE-2021-41773'"),
           "examine": _str("Exploit path to examine/copy"),
           "flags": _str("Extra flags e.g. --json -w -t")},
          ["query"]),

    _tool("evil-winrm", "WinRM shell for pentesting powerful post-exploitation on Windows",
          "gem install evil-winrm",
          {"host": _str("Target host"),
           "username": _str("Username"),
           "password": _str("Password"),
           "hash": _str("NTLM hash for pass-the-hash"),
           "command": _str("Command to execute on connection"),
           "ssl": _bool("Use SSL"),
           "flags": _str("Extra flags")},
          ["host", "username"]),

    _tool("crackmapexec", "Swiss army knife for pentesting Windows/Active Directory networks",
          "pip install crackmapexec || docker pull byt3bl33d3r/crackmapexec",
          {"target": _str("Target IP, range, or CIDR"),
           "service": _str("Service/protocol", enum=["smb", "winrm", "ssh", "mssql", "rdp", "ftp", "ldap"]),
           "username": _str("Username or file"),
           "password": _str("Password or file"),
           "hash": _str("NTLM hash"),
           "command": _str("Command to execute"),
           "module": _str("CME module to use e.g. mimikatz, lsassy"),
           "flags": _str("Extra flags e.g. --shares --sam --lsa --no-bruteforce")},
          ["target", "service"]),

    _tool("impacket-psexec", "PsExec-like functionality using SMB remote command execution",
          "pip install impacket",
          {"target": _str("Target host"),
           "username": _str("Username"),
           "password": _str("Password"),
           "hash": _str("NTLM hash"),
           "domain": _str("Domain name"),
           "command": _str("Command to execute"),
           "flags": _str("Extra impacket flags")},
          ["target", "username"]),

    _tool("impacket-smbclient", "SMB client for file share enumeration and access",
          "pip install impacket",
          {"target": _str("Target host"),
           "username": _str("Username"),
           "password": _str("Password"),
           "hash": _str("NTLM hash"),
           "domain": _str("Domain"),
           "command": _str("SMB command to execute"),
           "share": _str("SMB share name")},
          ["target"]),

    _tool("impacket-secretsdump", "Dump hashes and secrets from Windows systems remotely",
          "pip install impacket",
          {"target": _str("Target as domain/user:password@host"),
           "hash": _str("NTLM hash for PTH"),
           "domain": _str("Domain name"),
           "just_dc": _bool("Only extract NTDS.dit credentials"),
           "flags": _str("Extra flags")},
          ["target"]),

    _tool("impacket-wmiexec", "Remote execution via WMI fileless, no service installation",
          "pip install impacket",
          {"target": _str("Target host"),
           "username": _str("Username"),
           "password": _str("Password"),
           "hash": _str("NTLM hash"),
           "domain": _str("Domain"),
           "command": _str("Command to execute")},
          ["target", "username"]),

    _tool("beef", "Browser Exploitation Framework hook and exploit browsers via XSS",
          "sudo apt install beef-xss -y",
          {"action": _str("Action", enum=["start", "list_hooks", "execute_module", "get_logs"]),
           "hook_url": _str("URL of the BeEF hook script"),
           "api_key": _str("BeEF API key"),
           "module": _str("Module to execute on hooked browser"),
           "flags": _str("Extra flags")},
          ["action"]),

    _tool("routersploit", "Exploitation framework for embedded devices and routers",
          "pip install routersploit",
          {"target": _str("Target IP"),
           "module": _str("Module path e.g. exploits/routers/cisco/cisco_6500_ios_xe_rce"),
           "option": _str("Module option as KEY=VALUE"),
           "scan": _bool("Run autopwn scanner")},
          ["target"]),

    _tool("ysoserial", "Generate Java deserialization payloads for various gadget chains",
          "wget https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar",
          {"payload_type": _str("Gadget chain e.g. CommonsCollections1, Spring1, Groovy1"),
           "command": _str("Command to execute"),
           "format": _str("Output format", enum=["base64", "hex", "raw"])},
          ["payload_type", "command"]),
]

_PASSWORD: list[dict] = [
    _tool("hydra", "Fast network login cracker supporting 50+ protocols",
          "sudo apt install hydra -y",
          {"target": _str("Target IP or hostname"),
           "service": _str("Service/protocol e.g. ssh, ftp, http-post-form, smb, rdp, mysql, pop3"),
           "username": _str("Username or -L file.txt"),
           "password": _str("Password or -P wordlist.txt"),
           "port": _int("Target port"),
           "threads": _int("Number of threads", default=16),
           "http_form_path": _str("HTTP form path for http-post-form"),
           "http_form_data": _str("HTTP form data with ^USER^ and ^PASS^ markers"),
           "flags": _str("Extra flags e.g. -V -f -t 64")},
          ["target", "service"]),

    _tool("medusa", "Speedy, massively parallel, modular login brute-forcer",
          "sudo apt install medusa -y",
          {"target": _str("Target host or file of hosts"),
           "username": _str("Username or file"),
           "password": _str("Password or file"),
           "module": _str("Module e.g. ssh, ftp, http, smb, mssql, rdp"),
           "threads": _int("Threads per host", default=16),
           "flags": _str("Extra flags e.g. -v 6 -f")},
          ["target", "module"]),

    _tool("hashcat", "Advanced GPU-based hash cracking tool",
          "sudo apt install hashcat -y",
          {"hash_file": _str("File containing hashes to crack"),
           "hash_type": _int("Hash type (-m) e.g. 0=MD5, 1000=NTLM, 3200=bcrypt"),
           "attack_mode": _int("Attack mode: 0=dict, 1=combo, 3=mask, 6=hybrid", default=0),
           "wordlist": _str("Wordlist file path"),
           "mask": _str("Mask for mask attack e.g. ?u?l?l?l?d?d"),
           "rules": _str("Rules file e.g. /usr/share/hashcat/rules/rockyou-30000.rule"),
           "session": _str("Session name for restore"),
           "flags": _str("Extra flags e.g. --force --show --status")},
          ["hash_file", "hash_type"]),

    _tool("john", "John the Ripper flexible hash cracker with GPU support",
          "sudo apt install john -y",
          {"hash_file": _str("File containing hashes"),
           "wordlist": _str("Wordlist file path"),
           "format": _str("Hash format e.g. md5crypt, sha512crypt, nt, raw-md5"),
           "rules": _str("Mangling rules e.g. Jumbo, KoreLogic"),
           "incremental": _bool("Use incremental (brute force) mode"),
           "show": _bool("Show cracked passwords"),
           "flags": _str("Extra flags")},
          ["hash_file"]),

    _tool("crunch", "Wordlist generator create custom wordlists",
          "sudo apt install crunch -y",
          {"min_len": _int("Minimum word length"),
           "max_len": _int("Maximum word length"),
           "charset": _str("Character set e.g. abcdefghijklmnopqrstuvwxyz0123456789"),
           "pattern": _str("Pattern with @ for lowercase, , for uppercase, % for digits, ^ for symbols"),
           "output": _str("Output file"),
           "flags": _str("Extra flags")},
          ["min_len", "max_len"]),

    _tool("cewl", "Custom wordlist generator from website content",
          "sudo apt install cewl -y || gem install cewl",
          {"url": _str("Target URL to spider"),
           "depth": _int("Spider depth", default=2),
           "min_word_length": _int("Minimum word length", default=6),
           "with_numbers": _bool("Include words with numbers"),
           "email": _bool("Extract email addresses"),
           "output": _str("Output file"),
           "flags": _str("Extra flags")},
          ["url"]),

    _tool("cupp", "Common User Passwords Profiler generate targeted wordlists from OSINT",
          "pip install cupp",
          {"interactive": _bool("Use interactive mode to gather target info"),
           "wordlist": _str("Existing wordlist to improve"),
           "flags": _str("Extra flags e.g. -l (download large wordlist)")},
          []),

    _tool("patator", "Multi-purpose brute-forcer with a modular design",
          "pip install patator",
          {"module": _str("Module e.g. ssh_login, ftp_login, http_fuzz, ldap_login, mysql_login"),
           "host": _str("Target host"),
           "user": _str("Username or FILE0"),
           "password": _str("Password or FILE1"),
           "payloads": _str("Payload files e.g. 0=users.txt 1=passwords.txt"),
           "filter": _str("Ignore responses matching pattern"),
           "threads": _int("Threads", default=10),
           "flags": _str("Extra flags")},
          ["module"]),
]

_NETWORK: list[dict] = [
    _tool("tshark", "Terminal-based Wireshark capture and analyse network traffic",
          "sudo apt install tshark -y",
          {"interface": _str("Network interface e.g. eth0, wlan0"),
           "capture_filter": _str("BPF capture filter e.g. 'port 80'"),
           "display_filter": _str("Wireshark display filter e.g. 'http.request'"),
           "duration": _int("Capture duration in seconds"),
           "count": _int("Stop after N packets"),
           "read_file": _str("Read from pcap file instead of live capture"),
           "output": _str("Write to pcap file"),
           "flags": _str("Extra flags e.g. -V -x -T json")},
          []),

    _tool("tcpdump", "Command-line packet analyser",
          "sudo apt install tcpdump -y",
          {"interface": _str("Network interface"),
           "filter": _str("BPF filter e.g. 'host 192.168.1.1 and port 443'"),
           "count": _int("Number of packets to capture"),
           "write": _str("Output pcap file"),
           "read": _str("Read from pcap file"),
           "flags": _str("Extra flags e.g. -nn -vv -XX -A")},
          []),

    _tool("netcat", "Swiss army knife of networking port scan, banner grab, reverse shell, file transfer",
          "sudo apt install netcat-openbsd -y",
          {"host": _str("Target host"),
           "port": _int("Target port"),
           "mode": _str("Mode", enum=["connect", "listen", "scan"]),
           "command": _str("Execute command on connect"),
           "udp": _bool("Use UDP instead of TCP"),
           "flags": _str("Extra flags e.g. -nv -w 3")},
          ["port"]),

    _tool("socat", "Multipurpose relay tunnels, port forwarding, reverse shells",
          "sudo apt install socat -y",
          {"address1": _str("First address e.g. TCP-LISTEN:4444,reuseaddr"),
           "address2": _str("Second address e.g. EXEC:/bin/bash or TCP:10.0.0.1:4444"),
           "flags": _str("Extra flags e.g. -v -d -d")},
          ["address1", "address2"]),

    _tool("responder", "LLMNR, NBT-NS and MDNS poisoner capture NTLMv2 hashes",
          "pip install responder || sudo apt install responder -y",
          {"interface": _str("Network interface to listen on"),
           "flags": _str("Flags e.g. -w -d -F -P (wpad, DHCP, ForceWpadAuth, ProxyAuth)"),
           "lm": _bool("Enable LM downgrade"),
           "analyze": _bool("Analyze mode only no poisoning")},
          ["interface"]),

    _tool("mitm6", "IPv6 MITM exploits Windows preference for IPv6 to capture credentials",
          "pip install mitm6",
          {"interface": _str("Network interface"),
           "domain": _str("Target domain (to relay to)"),
           "relay_target": _str("NTLM relay target"),
           "flags": _str("Extra flags e.g. --ignore-nofqdn")},
          ["interface"]),

    _tool("bettercap", "Network attack framework ARP poisoning, HTTPS stripping, credential sniffing",
          "sudo apt install bettercap -y",
          {"interface": _str("Network interface"),
           "caplet": _str("Caplet file to execute"),
           "command": _str("Command to execute in interactive mode"),
           "flags": _str("Extra flags e.g. -no-colors -silent")},
          ["interface"]),

    _tool("arp-scan", "ARP host discovery on local networks",
          "sudo apt install arp-scan -y",
          {"interface": _str("Network interface"),
           "target": _str("Target range or IP e.g. 192.168.1.0/24"),
           "localnet": _bool("Scan local network"),
           "flags": _str("Extra flags e.g. --retry=3 --backoff=1.5")},
          []),
]

_POST_EXPLOIT: list[dict] = [
    _tool("bloodhound-python", "Python ingestor for BloodHound Active Directory attack path analysis",
          "pip install bloodhound",
          {"domain": _str("Target domain"),
           "username": _str("Domain username"),
           "password": _str("Password"),
           "hash": _str("NTLM hash"),
           "collection_method": _str("Collection method(s)", enum=["All", "DCOnly", "Group", "Session", "Trusts", "LocalAdmin", "RDP", "DCOM", "PSRemote"]),
           "dc": _str("Domain controller hostname/IP"),
           "dns_tcp": _bool("Use TCP for DNS"),
           "flags": _str("Extra flags")},
          ["domain", "username"]),

    _tool("empire", "PowerShell/Python post-exploitation framework",
          "sudo apt install powershell-empire -y || docker pull bcsecurity/empire",
          {"action": _str("Action", enum=["start", "listener", "stager", "agent", "module"]),
           "listener_type": _str("Listener type e.g. http, https, redirector"),
           "stager": _str("Stager type e.g. windows/launcher_bat, multi/launcher"),
           "module": _str("Module path"),
           "options": _str("Module options as KEY=VALUE")},
          ["action"]),

    _tool("ligolo-ng", "Advanced tunneling/pivoting agent-based SOCKS proxy without SOCKS config",
          "go install github.com/nicocha30/ligolo-ng/cmd/proxy@latest && go install github.com/nicocha30/ligolo-ng/cmd/agent@latest",
          {"mode": _str("Run as proxy or generate agent", enum=["proxy", "agent_generate"]),
           "listen_addr": _str("Proxy listen address e.g. 0.0.0.0:11601"),
           "server": _str("Agent connect-back address e.g. 10.0.0.1:11601"),
           "flags": _str("Extra flags")},
          ["mode"]),

    _tool("chisel", "Fast TCP/UDP tunnel over HTTP port forwarding and pivoting",
          "go install github.com/jpillora/chisel@latest",
          {"mode": _str("Run as server or client", enum=["server", "client"]),
           "listen": _str("Server listen address e.g. 0.0.0.0:8080"),
           "server_url": _str("Server URL for client mode"),
           "tunnels": _str("Tunnel specifications e.g. 1080:socks 3306:localhost:3306"),
           "flags": _str("Extra flags e.g. --reverse --socks5")},
          ["mode"]),

    _tool("pwncat", "Post-exploitation shell with file transfer, privilege escalation, and persistence",
          "pip install pwncat-cs",
          {"mode": _str("Operation mode", enum=["connect", "listen", "bind"]),
           "host": _str("Target host"),
           "port": _int("Port to connect/listen on"),
           "protocol": _str("Protocol", enum=["tcp", "ssl", "ssh"]),
           "command": _str("Command to run on connection")},
          ["port"]),

    _tool("impacket-wmiexec", "Remote code execution via WMI no service installation needed (duplicate for post-exploit use)",
          "pip install impacket",
          {"target": _str("Target host"),
           "username": _str("Username"),
           "password": _str("Password"),
           "hash": _str("NTLM hash for PTH"),
           "domain": _str("Domain"),
           "command": _str("Command to run")},
          ["target", "username"]),
]

_OSINT: list[dict] = [
    _tool("sherlock", "Hunt down social media accounts by username across 400+ sites",
          "pip install sherlock-project",
          {"username": _str("Username to search for"),
           "sites": _str("Comma-separated site list (empty for all)"),
           "output": _str("Output directory"),
           "flags": _str("Extra flags e.g. --print-found --timeout 10")},
          ["username"]),

    _tool("holehe", "Check if an email is registered on 120+ sites",
          "pip install holehe",
          {"email": _str("Email address to check"),
           "only_used": _bool("Show only sites where the email is registered"),
           "flags": _str("Extra flags")},
          ["email"]),

    _tool("maigret", "Collect a dossier on a person by username across 3000+ sites",
          "pip install maigret",
          {"username": _str("Username to search"),
           "output": _str("Output directory"),
           "report_type": _str("Report type", enum=["html", "pdf", "txt", "json", "csv"]),
           "flags": _str("Extra flags e.g. --no-recursion --timeout 10")},
          ["username"]),

    _tool("phoneinfoga", "Phone number reconnaissance carrier, region, OSINT queries",
          "go install github.com/sundowndev/phoneinfoga/v2/cmd/phoneinfoga@latest",
          {"number": _str("Phone number in E.164 format e.g. +14151234567"),
           "scanner": _str("Scanners to use e.g. local,numverify,googlecse"),
           "output": _str("Output file")},
          ["number"]),

    _tool("social-analyzer", "Find social media profiles and analyse digital footprint",
          "pip install social-analyzer",
          {"username": _str("Username to search"),
           "sites": _str("Sites to scan (empty for all)"),
           "mode": _str("Analysis mode", enum=["fast", "normal", "advanced"]),
           "output": _str("Output file")},
          ["username"]),
]

_CODE_AUDIT: list[dict] = [
    _tool("semgrep", "Fast static analysis for finding bugs and security issues in code",
          "pip install semgrep",
          {"targets": _str("Path to scan (file or directory)"),
           "config": _str("Rule config e.g. auto, p/security-audit, p/owasp-top-ten"),
           "severity": _str("Minimum severity", enum=["INFO", "WARNING", "ERROR"]),
           "output_format": _str("Output format", enum=["text", "json", "sarif"]),
           "exclude": _str("Paths to exclude e.g. 'tests/,vendor/'"),
           "flags": _str("Extra flags e.g. --no-git-ignore --metrics=off")},
          ["targets"]),

    _tool("bandit", "Security linter for Python finds common security issues",
          "pip install bandit",
          {"target": _str("Python file or directory to scan"),
           "level": _str("Issue severity filter", enum=["l", "m", "h"]),
           "confidence": _str("Issue confidence filter", enum=["l", "m", "h"]),
           "recursive": _bool("Scan directories recursively"),
           "output_format": _str("Output format", enum=["txt", "json", "xml", "csv", "html"]),
           "flags": _str("Extra flags e.g. --skip B101,B601")},
          ["target"]),

    _tool("trufflehog", "Find leaked credentials in git history, filesystems, S3, etc.",
          "go install github.com/trufflesecurity/trufflehog/v3@latest",
          {"source_type": _str("Source type", enum=["git", "github", "gitlab", "filesystem", "s3", "gcs", "docker", "circleci"]),
           "path_or_url": _str("Path or URL to scan"),
           "only_verified": _bool("Only report verified secrets"),
           "output_format": _str("Output format", enum=["json", "text"]),
           "flags": _str("Extra flags e.g. --since-commit HEAD~50 --concurrency 8")},
          ["source_type", "path_or_url"]),

    _tool("gitleaks", "Detect hardcoded secrets and sensitive information in git repos",
          "go install github.com/gitleaks/gitleaks/v8@latest",
          {"source": _str("Path to git repo, file, or directory"),
           "report_format": _str("Report format", enum=["json", "csv", "sarif", "junit"]),
           "report_path": _str("Report output path"),
           "config": _str("Custom config file"),
           "log_opts": _str("Git log options e.g. --all --since=2020-01-01"),
           "flags": _str("Extra flags e.g. --verbose --no-git")},
          ["source"]),

    _tool("grype", "Vulnerability scanner for container images and filesystems / dependency files",
          "go install github.com/anchore/grype@latest",
          {"target": _str("Target: image name, dir, sbom file, or file path"),
           "severity": _str("Fail if severity found", enum=["critical", "high", "medium", "low"]),
           "output": _str("Output format", enum=["table", "json", "sarif", "cyclonedx"]),
           "flags": _str("Extra flags e.g. --only-fixed --add-cpes-if-none")},
          ["target"]),

    _tool("syft", "Generate Software Bill of Materials (SBOM) from any source",
          "go install github.com/anchore/syft@latest",
          {"target": _str("Target: container image, dir, or file"),
           "output_format": _str("SBOM format", enum=["syft-json", "cyclonedx-json", "spdx-json", "table"]),
           "exclude": _str("Paths to exclude"),
           "flags": _str("Extra flags")},
          ["target"]),

    _tool("retire-js", "Scanner to detect use of JavaScript libraries with known vulnerabilities",
          "npm install -g retire",
          {"target_path": _str("Path to JavaScript project or node_modules"),
           "js_file": _str("Path to specific JS file"),
           "output_format": _str("Output format", enum=["json", "text", "cyclonedx"]),
           "flags": _str("Extra flags e.g. --verbose --outputformat json")},
          []),
]

BASH_TOOL: dict = {
    # The generic shell escape hatch lets the agent install dependencies,
    # combine tools, or run project-specific commands that do not justify a
    # dedicated registry entry.
    "name": "bash",
    "description": (
        "Execute any bash shell command. Use this to install missing tools "
        "(e.g. apt install, pip install, go install), run custom commands, chain tools, "
        "or perform any task not covered by specific tools."
    ),
    "install": "Built-in",
    "schema": {
        "type": "function",
        "function": {
            "name": "bash",
            "description": (
                "Execute any bash shell command. Use for installing tools, running custom scripts, "
                "chaining commands, reading files, and anything else. Always prefer specific tools "
                "when available, use bash for custom needs or installation."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "The bash command or script to execute. Can be multi-line.",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds (default 300). Use longer for scans.",
                        "default": 300,
                    },
                },
                "required": ["command"],
            },
        },
    },
}

MARK_GOAL_COMPLETE_TOOL: dict = {
    # This is the sentinel tool that ends an agent loop. It is exposed to the
    # model as a function so completion is an explicit structured action.
    "name": "mark_goal_complete",
    "description": "Call this ONLY when you have definitively achieved the attack goal. Provide comprehensive findings.",
    "install": "Built-in",
    "schema": {
        "type": "function",
        "function": {
            "name": "mark_goal_complete",
            "description": (
                "Signal that the attack goal has been achieved. "
                "Provide a detailed report of what was accomplished. "
                "Only call this when you have clear evidence of goal completion."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "report": {
                        "type": "string",
                        "description": "Comprehensive final report of the attack what was done, what was found, key findings.",
                    },
                    "achieved_objectives": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of specific objectives that were achieved.",
                    },
                    "evidence": {
                        "type": "string",
                        "description": "Concrete evidence of goal completion (credentials, shells, flags, screenshots, etc.).",
                    },
                    "recommendations": {
                        "type": "string",
                        "description": "Security recommendations and remediation advice for the target.",
                    },
                },
                "required": ["report", "achieved_objectives"],
            },
        },
    },
}

READ_FILE_TOOL: dict = {
    # Code-audit mode needs safe file inspection primitives in addition to
    # external scanners.
    "name": "read_file",
    "description": "Read the contents of a file from the filesystem.",
    "install": "Built-in",
    "schema": {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a file's content. Use for analysing code, configs, or any file on disk.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Absolute or relative file path.",
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "Maximum bytes to read (default 500000).",
                        "default": 500000,
                    },
                },
                "required": ["path"],
            },
        },
    },
}

LIST_FILES_TOOL: dict = {
    # The model uses this to discover source files without needing a shell
    # command for every repository layout.
    "name": "list_files",
    "description": "List files and directories recursively. Essential for code audit mode.",
    "install": "Built-in",
    "schema": {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "Recursively list files in a directory. Returns all file paths.",
            "parameters": {
                "type": "object",
                "properties": {
                    "directory": {
                        "type": "string",
                        "description": "Directory to list.",
                    },
                    "extensions": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Filter by extensions e.g. ['.py', '.js', '.php'].",
                    },
                    "exclude": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Directories to exclude e.g. ['node_modules', '.git', 'vendor'].",
                    },
                    "max_files": {
                        "type": "integer",
                        "description": "Maximum files to return (default 1000).",
                        "default": 1000,
                    },
                },
                "required": ["directory"],
            },
        },
    },
}

TOOL_REGISTRY: dict[str, list[dict]] = {
    "recon": _RECON,
    "web": _WEB,
    "exploit": _EXPLOIT,
    "password": _PASSWORD,
    "network": _NETWORK,
    "post_exploit": _POST_EXPLOIT,
    "osint": _OSINT,
    "code_audit": _CODE_AUDIT,
    "chain_exploit": _EXPLOIT + _POST_EXPLOIT + _WEB + _RECON,
}

_FLAT_INDEX: dict[str, dict] = {}
for _cat_tools in TOOL_REGISTRY.values():
    for _t in _cat_tools:
        _FLAT_INDEX[_t["name"]] = _t
_FLAT_INDEX["bash"] = BASH_TOOL
_FLAT_INDEX["mark_goal_complete"] = MARK_GOAL_COMPLETE_TOOL
_FLAT_INDEX["read_file"] = READ_FILE_TOOL
_FLAT_INDEX["list_files"] = LIST_FILES_TOOL

def get_category_tools(category: str) -> list[dict]:
    """Return tool schemas for one attack category plus loop control tools."""
    tools = TOOL_REGISTRY.get(category, [])
    schemas = [t["schema"] for t in tools]
    schemas.append(BASH_TOOL["schema"])
    schemas.append(MARK_GOAL_COMPLETE_TOOL["schema"])
    return schemas

def get_code_audit_tools() -> list[dict]:
    """Return scanner and file-system tools used by code audit mode."""
    schemas = [t["schema"] for t in _CODE_AUDIT]
    schemas.append(BASH_TOOL["schema"])
    schemas.append(READ_FILE_TOOL["schema"])
    schemas.append(LIST_FILES_TOOL["schema"])
    schemas.append(MARK_GOAL_COMPLETE_TOOL["schema"])
    return schemas

def get_chain_exploit_tools() -> list[dict]:
    """Return a de-duplicated toolset for multi-stage attack-chain work."""
    seen: set = set()
    schemas: list[dict] = []
    for cat in (_EXPLOIT, _POST_EXPLOIT, _WEB, _RECON):
        for t in cat:
            name = t["schema"]["function"]["name"]
            if name not in seen:
                seen.add(name)
                schemas.append(t["schema"])
    schemas.append(BASH_TOOL["schema"])
    schemas.append(MARK_GOAL_COMPLETE_TOOL["schema"])
    return schemas

def get_tool_install_cmd(name: str) -> str:
    """Return the install command hint for a registered tool name."""
    t = _FLAT_INDEX.get(name)
    return t["install"] if t else f"# Unknown tool: {name}"

def total_tool_count() -> int:
    """Count tools across categories as displayed by ``openmythos tools``."""
    return sum(len(v) for v in TOOL_REGISTRY.values())
