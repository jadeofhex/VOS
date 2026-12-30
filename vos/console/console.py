"""Interactive VOS console — the Metasploit-style primary interface.

Run ``vos`` (no arguments) and you land here. Set a target with
``/target``, answer the guided setup (scan intensity 1-3 plus yes/no
capability options), and the god-mode engine runs the full autonomous
engagement with live phase output. No flag archaeology, no multi-command
pipelines — the console *is* the tool.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, IntPrompt, Confirm

from vos import __version__


class _ConsolePrompt(Prompt):
    """Main-loop prompt without rich's default ': ' suffix — msf-style 'vos > '."""

    prompt_suffix = ""


class VOSConsole:
    """Interactive VOS console — Metasploit-style interface over VOSEngine."""

    SCAN_TYPES = ("quick", "standard", "deep")
    SCAN_DESCRIPTIONS = {
        "quick": "fast static triage — pattern scan + KB match, minimal tokens",
        "standard": "full pipeline — recon, static, KB, reasoning, exploits, review",
        "deep": "everything — standard + zero-day synthesis (LLM-crafted exploits)",
    }

    def __init__(self):
        self.console = Console()
        self.running = False
        self.target: Optional[Path] = None
        self.target_source: str = ""
        self.target_name: str = ""
        self.config = {
            "scan_type": "standard",
            "use_docker": False,
            "zeroday": False,
            "research": False,
        }
        self.engine = None
        self.last_result = None
        self.last_state = None

    # =========================================================================
    # Presentation
    # =========================================================================

    def show_banner(self):
        banner = r"""
     __     _____  ___                ____
     \ \   / / _ \/ __|              / ___|  ___  ___
      \ \_/ / (_) \__ \  _____  _____\___ \ / _ \/ __|
       \___/ \___/|___/ |_____|_____|____) | (_) \__ \
                                            \___/|___/
        """
        self.console.print(Panel(
            banner + f"\n   VOID OF SOURCE v{__version__} — Autonomous Security Research",
            style="bold cyan",
        ))
        self.console.print(
            "[dim]Type [bold]/help[/bold] for commands. Set a target with "
            "[bold]/target <repo>[/bold] to begin.[/dim]\n"
        )

    def show_init_message(self):
        """Honest, fast environment checks — no fake loading theater."""
        self.console.print("[*] Initializing VOS console...")
        try:
            from vos.config import get_config

            config = get_config()
            db_url = str(config.get("database.url", ""))
            db_path = db_url.replace("sqlite:///", "").replace("sqlite://", "")
            db_ok = (not db_path) or Path(db_path).exists()
            mark = "[green]✓[/green]" if db_ok else "[yellow]![/yellow]"
            self.console.print(f"  {mark} database: {db_url}")
            if not db_ok:
                self.console.print("      [dim]run [bold]vos init[/bold] to create it[/dim]")
        except Exception as exc:
            self.console.print(f"  [yellow]![/yellow] database check failed: {exc}")

        try:
            from vos.llm import LLMRouter

            router = LLMRouter()
            providers = router.list_providers()
            if providers:
                self.console.print(f"  [green]✓[/green] LLM providers: {', '.join(providers)}")
            else:
                self.console.print(
                    "  [yellow]![/yellow] no LLM providers configured — "
                    "[dim]vos models configure[/dim]"
                )
        except Exception as exc:
            self.console.print(f"  [yellow]![/yellow] provider check failed: {exc}")

        try:
            from vos.god_mode import GodModeConfig

            kb_path = Path(GodModeConfig.kb_path)
            if kb_path.exists():
                size_mb = kb_path.stat().st_size / (1024 * 1024)
                self.console.print(f"  [green]✓[/green] knowledge base: {size_mb:.0f} MB")
            else:
                self.console.print("  [yellow]![/yellow] knowledge base not found")
        except Exception:
            pass

        try:
            from vos.research.web_researcher import WebResearcher

            WebResearcher()
            self.console.print("  [green]✓[/green] research cache ready")
        except Exception:
            pass
        self.console.print()

    def show_help(self):
        help_text = """
[bold cyan]VOS Console Commands[/bold cyan]  (leading `/` optional)

[bold]Engagement:[/bold]
  /target <repo>       Set target (local path or Git URL), then guided setup
  /scan \\[quick|standard|deep]   Start engagement with current target/config
  /run, /start         Aliases for /scan
  /options             Show current configuration
  /set <key> <value>   Set a config option (scan_type, use_docker, zeroday, research)

[bold]Results:[/bold]
  /status              Phase progress, timings, LLM token savings
  /findings \\[n|id]     Confirmed findings (detail with an index or id)
  /leads               Leads from the investigation database
  /exploit <n|id>      Full exploit detail: method, payload, evidence, PoC files
  /research <query>    Autonomous internet research (NVD + public PoC hunt)
  /kb <query>          Search the CVE + exploit knowledge base

[bold]System:[/bold]
  /models [list|status]   LLM provider overview
  /clear               Clear the screen
  /help                This help
  /exit, /quit         Exit console
        """
        self.console.print(Panel(help_text, title="Help", border_style="cyan"))

    # =========================================================================
    # Target + guided setup
    # =========================================================================

    def set_target(self, arg: str = ""):
        """Resolve a target (local path or Git URL), recon it, then guided setup."""
        raw = (arg or "").strip()
        if not raw:
            raw = Prompt.ask(
                "[cyan]Repository URL or local source directory[/cyan]", default=""
            ).strip()
        if not raw:
            self.console.print("[yellow]No target specified.[/yellow]")
            return

        self.target_source = raw
        candidate = Path(raw).expanduser()
        if candidate.exists():
            if not candidate.is_dir():
                self.console.print(f"[red]Not a directory: {candidate}[/red]")
                return
            self.target = candidate.resolve()
        elif raw.startswith(("/", "~", "./", "../")):
            # Looks like a local path but isn't there — a typo, not a repo URL.
            self.console.print(f"[red]Path does not exist: {raw}[/red]")
            return
        else:
            self.target = self._clone_target(raw)
            if self.target is None:
                return

        self.target_name = self.target.name
        self._recon_summary()
        self.guided_setup()

    def _clone_target(self, url: str) -> Optional[Path]:
        repo_name = url.rstrip("/").split("/")[-1]
        if repo_name.endswith(".git"):
            repo_name = repo_name[:-4]
        if not repo_name:
            self.console.print("[red]Cannot infer repository name from URL.[/red]")
            return None
        repo_root = Path.home() / ".vos" / "repositories"
        repo_root.mkdir(parents=True, exist_ok=True)
        target_path = repo_root / repo_name
        if target_path.exists():
            self.console.print(
                f"[green]✓[/green] Using existing clone: {target_path}"
            )
            return target_path
        self.console.print(f"[cyan]Cloning {url} ...[/cyan]")
        try:
            clone = subprocess.run(
                ["git", "clone", "--depth", "1", url, str(target_path)],
                capture_output=True, text=True, timeout=600,
            )
        except subprocess.TimeoutExpired:
            self.console.print("[red]Clone timed out (600s).[/red]")
            return None
        except OSError as exc:
            self.console.print(f"[red]Clone failed: {exc}[/red]")
            return None
        if clone.returncode != 0:
            self.console.print(f"[red]Clone failed: {clone.stderr[:400]}[/red]")
            return None
        self.console.print(f"[green]✓[/green] Cloned to {target_path}")
        return target_path

    def _recon_summary(self):
        assert self.target is not None
        try:
            from vos.repository import RepositoryMetadata, LanguageDetector

            meta = RepositoryMetadata(self.target).extract()
            languages = LanguageDetector(self.target).detect()
            top_langs = sorted(languages.items(), key=lambda x: x[1], reverse=True)[:3]
            lang_line = ", ".join(
                f"{k} ({v:.0f}%)" for k, v in top_langs
            ) or "unknown"
            self.console.print(Panel(
                f"[bold cyan]Target:[/bold cyan] {self.target}\n"
                f"[bold cyan]Name:[/bold cyan]   {self.target_name}\n"
                f"[bold cyan]Files:[/bold cyan]  {meta.get('total_files', 0)}   "
                f"[bold cyan]Size:[/bold cyan] {meta.get('total_size_bytes', 0) / 1024 / 1024:.2f} MB\n"
                f"[bold cyan]Languages:[/bold cyan] {lang_line}",
                title="Recon",
                border_style="cyan",
            ))
        except Exception as exc:
            self.console.print(f"[yellow]Recon summary unavailable: {exc}[/yellow]")

    def guided_setup(self):
        """Intensity 1-3 + yes/no capability options, then auto-start."""
        self.console.print(
            "\n[bold cyan]Scan intensity?[/bold cyan]"
        )
        for idx, scan_type in enumerate(self.SCAN_TYPES, 1):
            self.console.print(
                f"  [bold]{idx}[/bold] {scan_type.capitalize():<9} — "
                f"{self.SCAN_DESCRIPTIONS[scan_type]}"
            )
        choice = IntPrompt.ask("Choose", default=2, console=self.console)
        if choice not in (1, 2, 3):
            choice = 2
        self.config["scan_type"] = self.SCAN_TYPES[choice - 1]

        self.console.print()
        self.config["use_docker"] = Confirm.ask(
            "[bold]Launch target in Docker sandbox[/bold] "
            "[dim](dynamic testing against a live container)[/dim]",
            default=False,
            console=self.console,
        )
        self.config["zeroday"] = Confirm.ask(
            "[bold]Zero-day synthesis[/bold] "
            "[dim](LLM crafts + executes novel exploit variants)[/dim]",
            default=self.config["scan_type"] == "deep",
            console=self.console,
        )
        self.config["research"] = Confirm.ask(
            "[bold]Autonomous internet research[/bold] "
            "[dim](NVD advisories + public PoC hunting per finding)[/dim]",
            default=self.config["scan_type"] == "deep",
            console=self.console,
        )

        summary = Table(show_header=True, header_style="bold cyan", title="Configuration")
        summary.add_column("Setting", style="cyan")
        summary.add_column("Value")
        summary.add_row("Target", str(self.target))
        summary.add_row("Intensity", self.config["scan_type"])
        summary.add_row("Docker sandbox", "yes" if self.config["use_docker"] else "no")
        summary.add_row("Zero-day synthesis", "yes" if self.config["zeroday"] else "no")
        summary.add_row("Web research", "yes" if self.config["research"] else "no")
        self.console.print()
        self.console.print(summary)

        if Confirm.ask("\n[bold]Start engagement now?[/bold]", default=True, console=self.console):
            self.start_engagement()
        else:
            self.console.print(
                "[yellow]Configuration saved.[/yellow] "
                "[dim]Run [bold]/scan[/bold] to start when ready.[/dim]"
            )

    # =========================================================================
    # Engagement
    # =========================================================================

    def start_engagement(self):
        """Run the full god-mode engagement on VOSEngine with live phase output."""
        if self.target is None:
            self.console.print("[red]No target set. Use /target first.[/red]")
            return

        from vos.god_mode import VOSEngine, GodModeConfig

        scan_type = self.config["scan_type"]
        if scan_type not in self.SCAN_TYPES:
            scan_type = "standard"

        self.console.print()
        try:
            if self.engine is None:
                self.console.print(
                    "[*] Initializing engine (knowledge graph build on first "
                    "run may take a minute)..."
                )
                engine = VOSEngine(GodModeConfig(
                    use_docker=bool(self.config["use_docker"]),
                    enable_research=bool(self.config["research"]),
                    enable_zero_day=bool(self.config["zeroday"]) or scan_type == "deep",
                ))
                engine.initialize()
                engine.add_console_listener(self._phase_listener)
                self.engine = engine
                self.console.print("[green]✓[/green] Engine ready")
            else:
                # /set changes (or guided-setup answers) since the last
                # engagement apply to this run — the orchestrator is rebuilt
                # per run and reads the config at build time.
                self.engine.config.use_docker = bool(self.config["use_docker"])
                self.engine.config.enable_research = bool(self.config["research"])
                self.engine.config.enable_zero_day = (
                    bool(self.config["zeroday"]) or scan_type == "deep"
                )

            self.console.print(
                f"[bold]▶ Starting {scan_type} engagement[/bold] "
                f"on [cyan]{self.target}[/cyan]\n"
            )
            result = asyncio.run(self.engine.run_engagement(
                target_path=str(self.target),
                target_name=self.target_name or self.target.name,
                scan_type=scan_type,
            ))
            self.last_result = result
            self.last_state = result.state
            self._save_last_engagement(result)
            self.show_engagement_summary(result)
        except KeyboardInterrupt:
            self.console.print("\n[yellow]Engagement interrupted.[/yellow]")
        except Exception as exc:
            self.console.print(f"[red]✗ Engagement failed: {exc}[/red]")

    def _phase_listener(self, node_id: str, event: str, node):
        """Live phase output during an engagement (orchestrator node hook)."""
        if event == "started":
            self.console.print(f"[cyan]▶ {node_id}[/cyan] [dim]running...[/dim]")
        elif event == "completed":
            self.console.print(
                f"[green]✓ {node_id}[/green] [dim]completed "
                f"({node.duration_seconds:.1f}s)[/dim]"
            )
        elif event == "failed":
            self.console.print(f"[red]✗ {node_id}[/red] [dim]failed: {node.error[:120]}[/dim]")

    def _save_last_engagement(self, result):
        state = result.state
        if state is None:
            return
        try:
            confirmed = [
                {
                    "vuln_id": v.get("vuln_id"),
                    "severity": v.get("severity"),
                    "file_path": v.get("file_path"),
                    "line_number": v.get("line_number"),
                    "function_name": v.get("function_name"),
                    "exploitation_evidence": v.get("exploitation_evidence"),
                    "exploit": v.get("exploit"),
                }
                for v in (state.confirmed_vulnerabilities or [])[:50]
                if isinstance(v, dict)
            ]
            payload = {
                "investigation_id": state.investigation_id,
                "target": str(self.target),
                "target_name": self.target_name,
                "scan_type": self.config["scan_type"],
                "config": dict(self.config),
                "success": result.success,
                "errors": result.errors,
                "static_findings": len(state.static_findings),
                "confirmed": len(state.confirmed_vulnerabilities),
                "confirmed_details": confirmed,
                "duration_seconds": state.duration_seconds,
                "report_path": (state.metadata or {}).get("report_path", ""),
                "advisories": (state.metadata or {}).get("advisories") or [],
                "advisory_draft": (state.metadata or {}).get("advisory_draft", ""),
                "research": (state.metadata or {}).get("research") or {},
                "zero_day_artifacts": (state.metadata or {}).get("zero_day_artifacts") or {},
                "saved_at": datetime.utcnow().isoformat(),
            }
            state_dir = Path.home() / ".vos" / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            out = state_dir / "last_engagement.json"
            out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
            self.console.print(f"[dim]Engagement state saved: {out}[/dim]")
        except Exception as exc:
            self.console.print(f"[dim]Could not save engagement state: {exc}[/dim]")

    def show_engagement_summary(self, result):
        state = result.state
        if state is None:
            self.console.print(f"[red]Engagement produced no state: {result.errors}[/red]")
            return

        fp_review = (state.phase_results or {}).get("fp_review") or {}
        fp_line = ""
        if fp_review.get("status") == "completed":
            confirmations = fp_review.get("confirmations") or {}
            fp_line = (
                f"FP review: {fp_review.get('reviewed', 0)} reviewed, "
                f"{fp_review.get('false_positives', 0)} false positives"
            )
            if confirmations and not confirmations.get("error"):
                fp_line += (
                    f" | confirmations: {confirmations.get('confirmed', 0)} confirmed, "
                    f"{confirmations.get('dismissed', 0)} dismissed, "
                    f"{confirmations.get('untested', 0)} untested"
                )

        metadata = state.metadata or {}
        zeroday = metadata.get("zero_day_artifacts") or {}
        advisories = metadata.get("advisories") or []
        research = metadata.get("research") or {}
        poc_total = sum(
            len((info or {}).get("poc_refs") or []) for info in research.values()
        )

        lines = [
            f"Static findings:   {len(state.static_findings)}",
            f"Confirmed vulns:   {len(state.confirmed_vulnerabilities)}",
            f"Dynamic tests:     {len(state.dynamic_findings)}",
        ]
        if fp_line:
            lines.append(fp_line)
        traces = metadata.get("reasoning_traces") or []
        if traces:
            lines.append(f"Deep-think traces: {len(traces)}")
        if zeroday.get("directory"):
            lines.append(
                f"Zero-day files:    {len(zeroday.get('files', []))} in {zeroday['directory']}"
            )
        if research:
            lines.append(f"Research:          {len(research)} findings, {poc_total} PoC refs")
        if advisories:
            lines.append(f"Advisories:        {len(advisories)} novel-finding CVE drafts")
        lines.append(f"Duration:          {state.duration_seconds:.1f}s")
        report_path = metadata.get("report_path", "n/a")
        lines.append(f"Report:            {report_path}")

        self.console.print(Panel(
            "\n".join(lines),
            title="[bold green]Engagement Complete[/bold green]",
            border_style="green" if result.success else "yellow",
        ))

        if state.confirmed_vulnerabilities:
            table = Table(title="Confirmed Vulnerabilities")
            table.add_column("#", style="dim")
            table.add_column("Type", style="red")
            table.add_column("Severity", style="bold")
            table.add_column("Location", style="cyan")
            table.add_column("Evidence", style="white")
            severity_styles = {
                "critical": "bold red", "high": "red",
                "medium": "yellow", "low": "blue", "info": "dim",
            }
            for idx, vuln in enumerate(state.confirmed_vulnerabilities, 1):
                evidence = "; ".join(vuln.get("exploitation_evidence", []) or [])[:100]
                location = (
                    f"{Path(str(vuln.get('file_path', '?'))).name}:"
                    f"{vuln.get('line_number', 0)}"
                )
                severity = str(vuln.get("severity", "")).lower()
                table.add_row(
                    str(idx),
                    str(vuln.get("vuln_id", "?")),
                    severity.upper() or "?",
                    location,
                    evidence,
                    style=severity_styles.get(severity),
                )
            self.console.print(table)
            self.console.print("[dim]/exploit <n> for full exploit detail[/dim]")

        if result.errors:
            self.console.print(f"[yellow]Errors: {result.errors}[/yellow]")

        try:
            from vos.llm.cache import LLMCache

            cache_stats = LLMCache().stats()
            saved = cache_stats.get("tokens_saved", 0)
            hits = cache_stats.get("hits", 0)
            if hits:
                self.console.print(
                    f"[dim]LLM cache: {hits} hits, ~{saved:,} tokens saved "
                    f"({cache_stats.get('entries', 0)} entries cached)[/dim]"
                )
        except Exception:
            pass

    # =========================================================================
    # Commands
    # =========================================================================

    def process_command(self, command: str):
        parts = command.strip().split()
        if not parts:
            return
        cmd = parts[0].lstrip("/").lower()
        args = parts[1:]

        if cmd in ("exit", "quit"):
            self.running = False
        elif cmd == "help":
            self.show_help()
        elif cmd == "target":
            self.set_target(" ".join(args))
        elif cmd in ("scan", "run", "start"):
            if args and args[0].lower() in self.SCAN_TYPES:
                self.config["scan_type"] = args[0].lower()
            self.start_engagement()
        elif cmd == "status":
            self.cmd_status()
        elif cmd == "options":
            self.cmd_options()
        elif cmd == "set":
            if len(args) >= 2:
                self.config[args[0].lower()] = " ".join(args[1:])
                self.console.print(
                    f"[green]✓[/green] {args[0]} = {' '.join(args[1:])}"
                )
            else:
                self.console.print("[red]Usage: /set <key> <value>[/red]")
        elif cmd == "findings":
            self.cmd_findings(args)
        elif cmd == "leads":
            self.cmd_leads()
        elif cmd == "exploit":
            self.cmd_exploit(args)
        elif cmd == "research":
            self.cmd_research(args)
        elif cmd == "kb":
            self.cmd_kb(args)
        elif cmd == "models":
            self.cmd_models(args)
        elif cmd == "clear":
            self.console.clear()
        else:
            self.console.print(f"[red]Unknown command: {cmd}[/red]")
            self.console.print("[dim]Type /help for available commands[/dim]")

    def cmd_status(self):
        self.console.print("\n[bold cyan]Status[/bold cyan]\n")
        info = Table(show_header=True, header_style="bold cyan")
        info.add_column("Property", style="cyan")
        info.add_column("Value")
        info.add_row("Target", str(self.target) if self.target else "[dim]not set[/dim]")
        info.add_row("Intensity", self.config["scan_type"])
        info.add_row("Docker", "yes" if self.config["use_docker"] else "no")
        info.add_row("Zero-day", "yes" if self.config["zeroday"] else "no")
        info.add_row("Research", "yes" if self.config["research"] else "no")
        if self.last_state is not None:
            info.add_row(
                "Last engagement",
                f"{self.last_state.investigation_id} "
                f"({len(self.last_state.confirmed_vulnerabilities)} confirmed, "
                f"{self.last_state.duration_seconds:.0f}s)",
            )
        self.console.print(info)

        nodes = getattr(getattr(self.engine, "orchestrator", None), "_nodes", None) or {}
        if nodes:
            phases = Table(title="Phases", show_lines=False)
            phases.add_column("Phase", style="cyan")
            phases.add_column("Status")
            phases.add_column("Seconds", justify="right", style="green")
            for node_id, node in nodes.items():
                status = node.status.value
                style = {
                    "completed": "green", "failed": "red",
                    "running": "cyan", "pending": "dim",
                }.get(status, "")
                phases.add_row(
                    node_id,
                    f"[{style}]{status}[/{style}]",
                    f"{node.duration_seconds:.1f}" if node.duration_seconds else "-",
                )
            self.console.print(phases)

    def cmd_options(self):
        self.console.print("\n[bold cyan]Options[/bold cyan] [dim](/set <key> <value>)[/dim]\n")
        for key, value in self.config.items():
            self.console.print(f"  [cyan]{key}[/cyan]: {value}")

    def cmd_findings(self, args: list[str]):
        state = self.last_state
        if state is not None and state.confirmed_vulnerabilities:
            confirmed = state.confirmed_vulnerabilities
            if args:
                self._show_finding_detail(args[0], confirmed)
                return
            table = Table(title=f"Confirmed findings ({len(confirmed)})")
            table.add_column("#", style="dim")
            table.add_column("Type", style="red")
            table.add_column("Severity", style="bold")
            table.add_column("Location", style="cyan")
            for idx, vuln in enumerate(confirmed, 1):
                location = (
                    f"{Path(str(vuln.get('file_path', '?'))).name}:"
                    f"{vuln.get('line_number', 0)}"
                )
                table.add_row(
                    str(idx),
                    str(vuln.get("vuln_id", "?")),
                    str(vuln.get("severity", "?")).upper(),
                    location,
                )
            self.console.print(table)
            self.console.print("[dim]/findings <n> for detail[/dim]")
            return
        self.show_findings()

    def _show_finding_detail(self, selector: str, confirmed: list[dict]):
        vuln = self._select_finding(selector, confirmed)
        if vuln is None:
            self.console.print(
                f"[yellow]No confirmed finding matches '{selector}'.[/yellow] "
                "[dim]Use an index (1..n) or a vuln_id.[/dim]"
            )
            return
        lines = [
            f"[bold]{vuln.get('vuln_id', '?')}[/bold] — severity "
            f"[bold red]{str(vuln.get('severity', '?')).upper()}[/bold red]",
            f"Location: [cyan]{vuln.get('file_path', '?')}:{vuln.get('line_number', 0)}[/cyan]"
            f" (function {vuln.get('function_name', '?')})",
        ]
        why = vuln.get("why_vulnerable") or vuln.get("description")
        if why:
            lines.append(f"Why: {str(why)[:600]}")
        exploit = vuln.get("exploit") or {}
        if exploit:
            lines.append(
                f"Exploit: [yellow]{exploit.get('method', '?')} "
                f"{exploit.get('endpoint', '?')}[/yellow]"
            )
            if exploit.get("payload"):
                lines.append(f"Payload: [yellow]{str(exploit.get('payload'))[:300]}[/yellow]")
        evidence = vuln.get("exploitation_evidence") or []
        if evidence:
            lines.append("[bold]Evidence:[/bold]")
            lines.extend(f"  - {str(ev)[:300]}" for ev in evidence[:8])
        dt = vuln.get("deep_think") or {}
        verdict = (dt.get("verdict") or {}) if isinstance(dt, dict) else {}
        if verdict:
            lines.append(
                f"Deep-think: {verdict.get('verdict')} "
                f"(confidence {verdict.get('confidence')}, "
                f"exploitability {verdict.get('exploitability')}, "
                f"action {verdict.get('action')})"
            )
        research = vuln.get("research") or {}
        refs = research.get("poc_refs") or []
        for ref in refs[:3]:
            lines.append(f"PoC ref: {ref.get('title', '')} {ref.get('url', '')}")
        self.console.print(Panel("\n".join(lines), title="Finding detail", border_style="red"))

    @staticmethod
    def _select_finding(selector: str, confirmed: list[dict]) -> Optional[dict]:
        if selector.isdigit():
            idx = int(selector)
            if 1 <= idx <= len(confirmed):
                return confirmed[idx - 1]
            return None
        selector_l = selector.lower()
        for vuln in confirmed:
            if str(vuln.get("vuln_id", "")).lower() == selector_l:
                return vuln
            if str(vuln.get("id", "")).lower() == selector_l:
                return vuln
        return None

    def show_findings(self):
        """DB-backed findings view (works without a live engagement)."""
        self.console.print("\n[bold cyan]Findings[/bold cyan]\n")
        try:
            from vos.storage import get_db
            from vos.storage.models import Finding

            db = get_db()
            db.create_tables()
            with db.session() as session:
                findings = session.query(Finding).all()
                if not findings:
                    self.console.print(
                        "[yellow]No confirmed findings yet.[/yellow] "
                        "[dim]Run an engagement with /target first.[/dim]"
                    )
                    return
                table = Table(show_header=True, header_style="bold cyan")
                table.add_column("ID", style="cyan")
                table.add_column("Title")
                table.add_column("Severity")
                table.add_column("Category")
                table.add_column("File")
                severity_style = {
                    "critical": "bold red", "high": "red",
                    "medium": "yellow", "low": "green", "info": "blue",
                }
                for finding in findings:
                    style = severity_style.get(finding.severity.value, "")
                    table.add_row(
                        finding.id,
                        finding.title[:50],
                        f"[{style}]{finding.severity.value}[/{style}]",
                        finding.vulnerability_category or "-",
                        finding.affected_file or "-",
                    )
                self.console.print(table)
        except Exception as exc:
            self.console.print(f"[red]Error loading findings: {exc}[/red]")

    def cmd_leads(self):
        self.console.print("\n[bold cyan]Leads[/bold cyan]\n")
        try:
            from vos.storage import get_db
            from vos.storage.models import Lead

            db = get_db()
            db.create_tables()
            with db.session() as session:
                leads = session.query(Lead).all()
                if not leads:
                    self.console.print(
                        "[yellow]No leads found.[/yellow] "
                        "[dim]Run an engagement with /target first.[/dim]"
                    )
                    return
                table = Table(show_header=True, header_style="bold cyan")
                table.add_column("ID", style="cyan")
                table.add_column("Title")
                table.add_column("Category")
                table.add_column("Status")
                table.add_column("Confidence")
                for lead in leads:
                    table.add_row(
                        lead.id,
                        lead.title[:50],
                        lead.category or "-",
                        lead.status.value,
                        f"{lead.confidence:.2f}",
                    )
                self.console.print(table)
                self.console.print(f"[dim]Total: {len(leads)} leads[/dim]")
        except Exception as exc:
            self.console.print(f"[red]Error loading leads: {exc}[/red]")

    def cmd_exploit(self, args: list[str]):
        state = self.last_state
        if state is None:
            self.console.print(
                "[yellow]No engagement run yet.[/yellow] "
                "[dim]Set a target with /target, then /scan.[/dim]"
            )
            return
        if not args:
            self.console.print("[red]Usage: /exploit <n|vuln_id>[/red]")
            return
        pool = list(state.confirmed_vulnerabilities or [])
        vuln = self._select_finding(args[0], pool)
        if vuln is None:
            # Fall back to static findings by id
            for finding in state.static_findings or []:
                if str(finding.get("id", "")).lower() == args[0].lower():
                    vuln = finding
                    break
        if vuln is None:
            self.console.print(f"[yellow]Nothing matches '{args[0]}'.[/yellow]")
            return

        lines = [
            f"[bold]{vuln.get('vuln_id') or vuln.get('id', '?')}[/bold]",
            f"Location: [cyan]{vuln.get('file_path', '?')}:{vuln.get('line_number', 0)}[/cyan]",
        ]
        exploit = vuln.get("exploit") or {}
        if exploit:
            lines.append(
                f"Method:   [yellow]{exploit.get('method', '?')}[/yellow] "
                f"Endpoint: [yellow]{exploit.get('endpoint', '?')}[/yellow]"
            )
            if exploit.get("payload"):
                lines.append(f"Payload:  [yellow]{str(exploit.get('payload'))[:400]}[/yellow]")
            if exploit.get("headers"):
                lines.append(f"Headers:  {str(exploit.get('headers'))[:200]}")
        hyp = vuln.get("exploit_hypothesis") or {}
        if isinstance(hyp, dict) and hyp.get("attack_scenario"):
            lines.append("[bold]Attack scenario:[/bold]")
            lines.extend(f"  {i}. {s}" for i, s in enumerate(hyp["attack_scenario"], 1))
            if hyp.get("test_strategy"):
                lines.append(f"Decisive test: {hyp['test_strategy'][:400]}")
        evidence = vuln.get("exploitation_evidence") or []
        if evidence:
            lines.append("[bold]Execution evidence:[/bold]")
            lines.extend(f"  - {str(ev)[:300]}" for ev in evidence[:8])
        metadata = state.metadata or {}
        zeroday = metadata.get("zero_day_artifacts") or {}
        if zeroday.get("directory"):
            lines.append(
                f"[bold]Zero-day artifacts:[/bold] {zeroday['directory']} "
                f"(INDEX.md, bundle.json)"
            )
        self.console.print(Panel("\n".join(lines), title="Exploit detail", border_style="yellow"))

    def cmd_research(self, args: list[str]):
        query = " ".join(args).strip()
        if not query:
            query = Prompt.ask("[cyan]Research query[/cyan]", default="").strip()
        if not query:
            return
        self.console.print(f"[cyan]Researching: {query} ...[/cyan]")
        try:
            from vos.research.web_researcher import WebResearcher, run_research

            researcher = WebResearcher()
            refs = run_research(researcher.poc_hunt(query))
            results = run_research(researcher.search(query, limit=6))
            if not refs and not results:
                self.console.print(
                    "[yellow]No results (network unavailable or nothing found).[/yellow]"
                )
                return
            if refs:
                table = Table(title=f"PoC / exploit references ({len(refs)})")
                table.add_column("Title", style="cyan", max_width=50)
                table.add_column("URL", max_width=70)
                for ref in refs:
                    table.add_row(ref.get("title", "")[:60], ref.get("url", ""))
                self.console.print(table)
            if results:
                self.console.print(f"[dim]{len(results)} web results:[/dim]")
                for hit in results[:6]:
                    self.console.print(f"  • {hit.get('title', '')[:80]}")
                    self.console.print(f"    [dim]{hit.get('url', '')}[/dim]")
        except Exception as exc:
            self.console.print(f"[yellow]Research failed: {exc}[/yellow]")

    def cmd_kb(self, args: list[str]):
        query = " ".join(args).strip()
        if not query:
            self.console.print("[red]Usage: /kb <query>[/red]")
            return
        try:
            from vos.knowledge.cve_database import CVEDatabase

            db = CVEDatabase()
        except FileNotFoundError as exc:
            self.console.print(f"[red]{exc}[/red]")
            return
        try:
            cves = db.search_cves(query, limit=5)
            if cves:
                table = Table(title=f"CVE matches for '{query}'")
                table.add_column("CVE", style="cyan")
                table.add_column("Severity", style="red")
                table.add_column("Description", max_width=80)
                for cve in cves:
                    table.add_row(
                        cve.cve_id,
                        str(cve.severity or ""),
                        str(cve.description or "")[:150],
                    )
                self.console.print(table)
            else:
                self.console.print("[yellow]No CVE matches.[/yellow]")
            exploits = db.search_exploits(query, limit=5)
            if exploits:
                etable = Table(title=f"Exploit matches ({len(exploits)})")
                etable.add_column("Exploit ID", style="cyan")
                etable.add_column("CVE")
                etable.add_column("Platform")
                etable.add_column("Title", max_width=60)
                for ex in exploits:
                    etable.add_row(
                        str(ex.exploit_id or ""),
                        str(ex.cve_id or "")[:24],
                        str(ex.platform or "")[:20],
                        str(ex.title or "")[:100],
                    )
                self.console.print(etable)
        except Exception as exc:
            self.console.print(f"[red]KB search failed: {exc}[/red]")

    def cmd_models(self, args: list[str]):
        sub = args[0].lower() if args else ""
        try:
            from vos.llm import LLMRouter

            router = LLMRouter()
            providers = router.list_providers()
        except Exception as exc:
            self.console.print(f"[red]Error loading models: {exc}[/red]")
            return

        if sub == "status":
            self._show_models_status()
            return

        self.console.print("\n[bold cyan]LLM Models[/bold cyan]\n")
        if not providers:
            self.console.print(
                "[yellow]No providers configured.[/yellow] "
                "[dim]Run [bold]vos models configure[/bold].[/dim]"
            )
            return
        table = Table(show_header=True, header_style="bold cyan")
        table.add_column("Provider", style="cyan")
        table.add_column("Model")
        table.add_column("Status")
        for name in providers:
            provider = router.get_provider(name)
            model = getattr(provider, "model", "?") if provider else "?"
            table.add_row(name, model, "[green]✓ Active[/green]")
        self.console.print(table)
        stats = router.cache_stats()
        self.console.print(
            f"[dim]This session: {stats.get('calls', 0)} calls, "
            f"{stats.get('cache_hits', 0)} cache hits, "
            f"~{stats.get('tokens_saved', 0):,} tokens saved[/dim]"
        )
        if sub == "test":
            self.console.print("[dim]Run [bold]vos models test[/bold] for connectivity tests.[/dim]")

    def _show_models_status(self):
        """Detailed model/provider diagnostic."""
        from vos.config import get_config
        import os

        self.console.print("\n[bold cyan]Model Provider Status[/bold cyan]\n")
        config = get_config()
        providers_config = config.get("llm.providers", {})
        if not providers_config:
            self.console.print("[yellow]No providers configured.[/yellow]")
            return
        table = Table(show_header=True, header_style="bold cyan")
        table.add_column("Provider", style="cyan")
        table.add_column("Enabled")
        table.add_column("Model")
        table.add_column("Credential")
        table.add_column("Source")
        for name, cfg in providers_config.items():
            enabled = "[green]Yes[/green]" if cfg.get("enabled") else "[dim]No[/dim]"
            api_key_env = cfg.get("api_key_env", "")
            env_key = os.environ.get(api_key_env, "") if api_key_env else ""
            stored_key = cfg.get("api_key", "")
            if env_key:
                cred, source = f"[green]✓[/green] {env_key[:8]}...", f"env:{api_key_env}"
            elif stored_key:
                cred, source = "[green]✓[/green] set", "config"
            elif name in ("free", "local"):
                cred, source = "[dim]N/A[/dim]", "local"
            else:
                cred, source = "[red]✗ Missing[/red]", "not configured"
            table.add_row(name, enabled, cfg.get("model", "") or "[dim]none[/dim]", cred, source)
        self.console.print(table)

    # =========================================================================
    # Main loop
    # =========================================================================

    def run(self):
        self.show_banner()
        self.show_init_message()

        self.running = True
        while self.running:
            try:
                command = _ConsolePrompt.ask(
                    "[bold cyan]vos[/bold cyan] [green]>[/green]",
                    console=self.console,
                )
            except KeyboardInterrupt:
                self.console.print("\n[yellow]Interrupted — type /exit to quit[/yellow]")
                continue
            except EOFError:
                break
            except Exception as exc:
                # rich Abort and prompt-layer failures must not kill the console
                self.console.print(f"[yellow]Prompt interrupted: {exc}[/yellow]")
                continue
            try:
                self.process_command(command)
            except KeyboardInterrupt:
                self.console.print("\n[yellow]Interrupted — type /exit to quit[/yellow]")
            except Exception as exc:
                # A failing command (corrupt KB, network drop, odd state)
                # prints one line and the console keeps running.
                self.console.print(f"[red]Command failed: {exc}[/red]")

        self.console.print("\n[green]Goodbye![/green]\n")
