"""Shared colors, Rich theme, banner, and spinner constants."""

from rich.theme import Theme

NEON_GREEN = "#00ff41"
NEON_RED = "#ff2244"
NEON_CYAN = "#00d4ff"
NEON_AMBER = "#ffaa00"
NEON_PURPLE = "#bf5fff"
DIM_GREY = "#444444"
BG_DARK = "#0d0d0d"
PANEL_BORDER = "#1a1a2e"

OPENMYTHOS_THEME = Theme(
    {
        "primary": f"bold {NEON_GREEN}",
        "danger": f"bold {NEON_RED}",
        "info": f"bold {NEON_CYAN}",
        "warning": f"bold {NEON_AMBER}",
        "accent": f"bold {NEON_PURPLE}",
        "muted": DIM_GREY,
        "panel.border": NEON_GREEN,
        "panel.title": f"bold {NEON_GREEN}",
        "progress.bar": NEON_GREEN,
        "progress.remaining": DIM_GREY,
        "progress.spinner": NEON_GREEN,
        "tool.name": f"bold {NEON_CYAN}",
        "tool.cmd": f"italic {NEON_AMBER}",
        "tool.output": "white",
        "tool.error": f"bold {NEON_RED}",
        "agent.thinking": f"italic {NEON_PURPLE}",
        "agent.action": f"bold {NEON_CYAN}",
        "agent.success": f"bold {NEON_GREEN}",
        "agent.fail": f"bold {NEON_RED}",
        "cve.critical": f"bold {NEON_RED}",
        "cve.high": f"bold {NEON_AMBER}",
        "cve.medium": "bold yellow",
        "cve.low": "bold green",
        "cve.none": DIM_GREY,
    }
)

LOGO = r"""
   ____                   __  ___      __  __
  / __ \____  ___  ____  /  |/  /_  __/ /_/ /_  ____  _____
 / / / / __ \/ _ \/ __ \/ /|_/ / / / / __/ __ \/ __ \/ ___/
/ /_/ / /_/ /  __/ / / / /  / / /_/ / /_/ / / / /_/ (__  )
\____/ .___/\___/_/ /_/_/  /_/\__, /\__/_/ /_/\____/____/
    /_/                       /____/
"""

BANNER = f"[bold #00ff41]{LOGO}[/bold #00ff41]"

TAGLINE = "[dim #00d4ff]LLM-guided red team console - v0.1.0[/]"

SPINNER_THINKING = "dots12"
SPINNER_RUNNING = "line"
SPINNER_LOADING = "bouncingBall"
