"""Terminal color output and Rich UI helpers for SiteProbe."""

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.theme import Theme


def esc(text: object) -> str:
    """Escape Rich markup in untrusted (target- or server-controlled) strings."""
    return escape(str(text))

SITEPROBE_THEME = Theme(
    {
        "info": "cyan",
        "success": "bold green",
        "warning": "bold yellow",
        "error": "bold red",
        "critical": "bold white on red",
        "muted": "dim white",
        "accent": "bold magenta",
        "header": "bold bright_blue",
    }
)

console = Console(theme=SITEPROBE_THEME)


def print_banner(target_url: str, mode: str = "full") -> None:
    """Render the SiteProbe startup banner."""
    banner_text = (
        "[bold bright_cyan]SiteProbe[/bold bright_cyan] "
        "[muted]v1.0.0 — Modular Website Audit CLI[/muted]\n"
        f"[info]Target:[/info] [bold white]{esc(target_url)}[/bold white]  "
        f"[info]Mode:[/info] [accent]{esc(mode.upper())}[/accent]"
    )
    console.print(
        Panel(
            banner_text,
            border_style="bright_blue",
            padding=(1, 2),
        )
    )


def print_section(title: str) -> None:
    """Print a styled section divider."""
    console.print(f"\n[header]━━━ {esc(title)} ━━━[/header]")


def status_badge(status: str) -> str:
    """Return a Rich-formatted status badge."""
    normalized = status.upper()
    if normalized in ("PASS", "OK", "GOOD"):
        return "[success]PASS[/success]"
    if normalized in ("WARN", "WARNING", "MEDIUM"):
        return "[warning]WARN[/warning]"
    if normalized in ("FAIL", "CRITICAL", "HIGH", "ERROR"):
        return "[error]FAIL[/error]"
    return "[info]INFO[/info]"
