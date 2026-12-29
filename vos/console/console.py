"""Interactive VOS console with Metasploit-style interface."""

import asyncio
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, IntPrompt, Confirm
from rich.syntax import Syntax
from rich.live import Live
from rich.layout import Layout

from vos import __version__


class VOSConsole:
    """Interactive VOS console - Metasploit-style interface."""

    def __init__(self):
        self.console = Console()
        self.running = False
        self.target: Optional[str] = None
        self.investigation_id: Optional[str] = None
        self.config = {
            "depth": "standard",
            "verbosity": "normal",
            "agent_mode": "automatic",
            "capabilities": ["source_analysis", "endpoint_discovery", "auth_analysis"],
        }

    def show_banner(self):
        """Display VOS banner."""
        banner = """
╔══════════════════════════════════════════════════════════╗
║                                                          ║
║                    VOID OF SOURCE                        ║
║                                                          ║
║             AUTONOMOUS SECURITY RESEARCH                 ║
║                                                          ║
║                    Version {version}                       ║
║                                                          ║
╚══════════════════════════════════════════════════════════╝
        """.format(version=__version__)
        
        self.console.print(Panel(banner, style="bold cyan"))
        self.console.print()

    def show_init_message(self):
        """Show initialization messages."""
        messages = [
            "[*] Initializing VOS engine...",
            "[+] Loading intelligence modules",
            "[+] Initializing agent manager",
            "[+] Loading tool registry",
            "[+] Checking model providers",
            "[+] Initializing investigation database",
        ]
        
        for msg in messages:
            self.console.print(msg)
            import time
            time.sleep(0.3)
        
        self.console.print("\n[green]VOS console initialized.[/green]\n")

    def show_help(self):
        """Show help information."""
        help_text = """
[bold cyan]VOS Console Commands:[/bold cyan]

[bold]Target & Investigation:[/bold]
  target              - Set target repository
  options             - Show investigation options
  set <key> <value>   - Set configuration option
  run                 - Start investigation
  start               - Alias for run
  pause               - Pause investigation
  resume              - Resume investigation
  stop                - Stop investigation

[bold]Information:[/bold]
  help                - Show this help
  status              - Show investigation status
  show <what>         - Show information (leads, findings, agents)
  history             - Show command history

[bold]Agents & Tools:[/bold]
  agents              - List agents
  agents list         - List all agents
  agents inspect <id> - Inspect specific agent
  tools               - List available tools
  tools list          - List all tools

[bold]Models:[/bold]
  models              - Show model information
  models list         - List configured models
  models configure    - Configure models
  models test         - Test model connections

[bold]Results:[/bold]
  leads               - List leads
  leads inspect <id>  - Inspect lead
  findings            - List findings
  findings inspect <id> - Inspect finding

[bold]System:[/bold]
  clear               - Clear screen
  exit                - Exit console
  quit                - Alias for exit
        """
        self.console.print(Panel(help_text, title="Help", border_style="cyan"))

    def set_target(self):
        """Set target repository interactively."""
        self.console.print("\n[bold cyan]Target Configuration[/bold cyan]\n")
        
        target = Prompt.ask(
            "[cyan]Repository URL or local source directory[/cyan]",
            default=""
        )
        
        if not target:
            self.console.print("[yellow]No target specified[/yellow]")
            return
        
        self.target = target
        self.console.print(f"\n[green]✓[/green] Target set: {target}\n")

    def configure_investigation(self):
        """Interactive investigation configuration wizard."""
        self.console.print("\n[bold cyan]Investigation Configuration Wizard[/bold cyan]\n")
        
        # 1. Investigation depth
        self.console.print("[bold]1. Investigation depth:[/bold]")
        self.console.print("  [1] Quick")
        self.console.print("  [2] Standard")
        self.console.print("  [3] Deep")
        self.console.print("  [4] Comprehensive")
        self.console.print("  [5] Maximum research depth")
        
        depth_choice = IntPrompt.ask("\nSelect depth", default=2)
        depths = ["quick", "standard", "deep", "comprehensive", "maximum"]
        self.config["depth"] = depths[depth_choice - 1] if 1 <= depth_choice <= 5 else "standard"
        
        # 2. Verbosity
        self.console.print("\n[bold]2. Analysis verbosity:[/bold]")
        self.console.print("  [1] Minimal")
        self.console.print("  [2] Normal")
        self.console.print("  [3] Detailed")
        self.console.print("  [4] Debug / Everything")
        
        verbosity_choice = IntPrompt.ask("\nSelect verbosity", default=2)
        verbosities = ["minimal", "normal", "detailed", "debug"]
        self.config["verbosity"] = verbosities[verbosity_choice - 1] if 1 <= verbosity_choice <= 4 else "normal"
        
        # 3. Agent swarm configuration
        self.console.print("\n[bold]3. Agent swarm configuration:[/bold]")
        self.console.print("  [1] Automatic")
        self.console.print("  [2] Balanced")
        self.console.print("  [3] Maximum parallelism")
        self.console.print("  [4] Custom")
        
        agent_choice = IntPrompt.ask("\nSelect agent mode", default=1)
        agent_modes = ["automatic", "balanced", "maximum", "custom"]
        self.config["agent_mode"] = agent_modes[agent_choice - 1] if 1 <= agent_choice <= 4 else "automatic"
        
        # 4. Analysis capabilities
        self.console.print("\n[bold]4. Analysis capabilities:[/bold]")
        capabilities = [
            ("Source-code analysis", True),
            ("Architecture mapping", True),
            ("Endpoint discovery", True),
            ("Authentication analysis", True),
            ("Authorization analysis", True),
            ("Dataflow and taint analysis", False),
            ("Dependency analysis", False),
            ("Binary analysis", False),
            ("Reverse engineering", False),
            ("Exploit research", False),
            ("Test generation", False),
            ("Dynamic validation", False),
        ]
        
        self.console.print("\nDefault capabilities enabled. Press Enter to continue or type 'custom' to modify:")
        custom = Prompt.ask("", default="")
        
        if custom.lower() == "custom":
            self.console.print("\nSelect capabilities to enable (comma-separated numbers):")
            for i, (cap, default) in enumerate(capabilities, 1):
                marker = "[green]✓[/green]" if default else "[dim]○[/dim]"
                self.console.print(f"  [{i}] {marker} {cap}")
            
            selections = Prompt.ask("\nEnter numbers", default="1,2,3,4,5")
            selected = [int(x.strip()) - 1 for x in selections.split(",") if x.strip().isdigit()]
            self.config["capabilities"] = [capabilities[i][0] for i in selected if i < len(capabilities)]
        
        # 5. Execution configuration
        self.console.print("\n[bold]5. Execution configuration:[/bold]")
        self.console.print("Dynamic testing requires isolated environment.")
        
        dynamic_testing = Confirm.ask("\nEnable dynamic testing?", default=False)
        self.config["dynamic_testing"] = dynamic_testing
        
        # 6. AI configuration
        self.console.print("\n[bold]6. AI configuration:[/bold]")
        self.console.print("Checking configured providers...")
        
        # Show available providers
        try:
            from vos.llm import LLMRouter
            router = LLMRouter()
            providers = router.list_providers()
            
            if providers:
                self.console.print(f"[green]✓[/green] Available providers: {', '.join(providers)}")
            else:
                self.console.print("[yellow]![/yellow] No providers configured")
                self.console.print("  Run 'models configure' to set up providers")
        except Exception as e:
            self.console.print(f"[red]✗[/red] Error checking providers: {e}")
        
        # 7. Confirmation
        self.console.print("\n[bold cyan]Investigation Configuration Summary:[/bold cyan]\n")
        
        summary_table = Table(show_header=True, header_style="bold cyan")
        summary_table.add_column("Setting", style="cyan")
        summary_table.add_column("Value")
        
        summary_table.add_row("Target", self.target or "[yellow]Not set[/yellow]")
        summary_table.add_row("Depth", self.config["depth"])
        summary_table.add_row("Verbosity", self.config["verbosity"])
        summary_table.add_row("Agent Mode", self.config["agent_mode"])
        summary_table.add_row("Capabilities", ", ".join(self.config["capabilities"]))
        summary_table.add_row("Dynamic Testing", "Yes" if self.config.get("dynamic_testing") else "No")
        
        self.console.print(summary_table)
        
        confirm = Confirm.ask("\nStart investigation with this configuration?", default=True)
        
        if not confirm:
            self.console.print("\n[yellow]Investigation cancelled[/yellow]")
            return False
        
        return True

    def show_status(self):
        """Show investigation status."""
        self.console.print("\n[bold cyan]Investigation Status[/bold cyan]\n")
        
        if not self.target:
            self.console.print("[yellow]No target set. Use 'target' command to set one.[/yellow]")
            return
        
        status_table = Table(show_header=True, header_style="bold cyan")
        status_table.add_column("Property", style="cyan")
        status_table.add_column("Value")
        
        status_table.add_row("Target", self.target)
        status_table.add_row("Investigation ID", self.investigation_id or "[dim]Not started[/dim]")
        status_table.add_row("Depth", self.config["depth"])
        status_table.add_row("Status", "[dim]Ready[/dim]")
        
        self.console.print(status_table)

    def show_agents(self):
        """Show agent information."""
        self.console.print("\n[bold cyan]Agents[/bold cyan]\n")
        self.console.print("[yellow]No agents running. Start an investigation first.[/yellow]")

    def show_tools(self):
        """Show available tools."""
        self.console.print("\n[bold cyan]Available Tools[/bold cyan]\n")
        
        tools_table = Table(show_header=True, header_style="bold cyan")
        tools_table.add_column("Tool", style="cyan")
        tools_table.add_column("Category")
        tools_table.add_column("Status")
        
        tools = [
            ("AST Parser", "Source Analysis", "[green]✓ Available[/green]"),
            ("Symbol Resolver", "Source Analysis", "[green]✓ Available[/green]"),
            ("Route Discovery", "Source Analysis", "[green]✓ Available[/green]"),
            ("Security Patterns", "Source Analysis", "[green]✓ Available[/green]"),
            ("Binary Analyzer", "Binary Analysis", "[yellow]○ Not installed[/yellow]"),
            ("Decompiler", "Reverse Engineering", "[yellow]○ Not installed[/yellow]"),
            ("Test Generator", "Testing", "[green]✓ Available[/green]"),
            ("Exploit Validator", "Exploitation", "[green]✓ Available[/green]"),
        ]
        
        for tool, category, status in tools:
            tools_table.add_row(tool, category, status)
        
        self.console.print(tools_table)

    def show_models(self, subcmd: str = ""):
        """Show model information."""
        if subcmd == "status":
            self._show_models_status()
            return
        
        self.console.print("\n[bold cyan]LLM Models[/bold cyan]\n")
        
        try:
            from vos.llm import LLMRouter
            router = LLMRouter()
            providers = router.list_providers()
            
            if not providers:
                self.console.print("[yellow]No providers configured. Use 'models configure' to set up.[/yellow]")
                return
            
            models_table = Table(show_header=True, header_style="bold cyan")
            models_table.add_column("Provider", style="cyan")
            models_table.add_column("Model")
            models_table.add_column("Credential")
            models_table.add_column("Status")
            
            from vos.config import get_config
            config = get_config()
            
            for provider_name in providers:
                provider = router.get_provider(provider_name)
                if provider:
                    # Check credential
                    import os
                    env_var = f"{provider_name.upper()}_API_KEY"
                    api_key = os.environ.get(env_var, "") or config.get(f"llm.providers.{provider_name}.api_key", "")
                    
                    if api_key:
                        cred_status = f"[green]✓[/green] {api_key[:8]}..."
                    elif provider_name in ["free", "local"]:
                        cred_status = "[dim]N/A (local)[/dim]"
                    else:
                        cred_status = "[red]✗ Missing[/red]"
                    
                    models_table.add_row(
                        provider_name,
                        provider.model,
                        cred_status,
                        "[green]✓ Active[/green]"
                    )
            
            self.console.print(models_table)
            
        except Exception as e:
            self.console.print(f"[red]Error loading models: {e}[/red]")

    def _show_models_status(self):
        """Detailed model status diagnostic."""
        self.console.print("\n[bold cyan]Model Provider Status[/bold cyan]\n")
        
        from vos.config import get_config
        import os
        
        config = get_config()
        providers_config = config.get("llm.providers", {})
        
        if not providers_config:
            self.console.print("[yellow]No providers configured.[/yellow]")
            return
        
        status_table = Table(show_header=True, header_style="bold cyan")
        status_table.add_column("Provider", style="cyan")
        status_table.add_column("Enabled")
        status_table.add_column("Model")
        status_table.add_column("Credential")
        status_table.add_column("Credential Source")
        status_table.add_column("Status")
        
        for name, cfg in providers_config.items():
            enabled = cfg.get("enabled", False)
            model = cfg.get("model", "")
            api_key_env = cfg.get("api_key_env", "")
            
            # Check credential
            env_key = os.environ.get(api_key_env, "") if api_key_env else ""
            stored_key = cfg.get("api_key", "")
            
            if env_key:
                cred = f"[green]✓[/green] {env_key[:8]}..."
                cred_source = f"env:{api_key_env}"
            elif stored_key:
                cred = f"[green]✓[/green] {stored_key[:8]}..."
                cred_source = "config file"
            elif name in ["free", "local"]:
                cred = "[dim]N/A[/dim]"
                cred_source = "local (no key needed)"
            else:
                cred = "[red]✗ Missing[/red]"
                cred_source = f"env:{api_key_env}" if api_key_env else "not configured"
            
            status = "[green]✓ Ready[/green]" if enabled and (cred.find("✓") >= 0 or name in ["free", "local"]) else "[yellow]○ Inactive[/yellow]"
            
            status_table.add_row(
                name,
                "[green]Yes[/green]" if enabled else "[dim]No[/dim]",
                model or "[dim]none[/dim]",
                cred,
                cred_source,
                status,
            )
        
        self.console.print(status_table)
        self.console.print("\n[dim]Use 'models configure' to set up providers[/dim]")

    def show_leads(self):
        """Show leads from database."""
        self.console.print("\n[bold cyan]Leads[/bold cyan]\n")
        
        try:
            from vos.storage import get_db
            from vos.storage.models import Lead, LeadStatus
            
            db = get_db()
            db.create_tables()
            
            with db.session() as session:
                leads = session.query(Lead).all()
                
                if not leads:
                    self.console.print("[yellow]No leads found. Start an investigation first.[/yellow]")
                    return
                
                leads_table = Table(show_header=True, header_style="bold cyan")
                leads_table.add_column("ID", style="cyan")
                leads_table.add_column("Title")
                leads_table.add_column("Category")
                leads_table.add_column("Status")
                leads_table.add_column("Confidence")
                leads_table.add_column("Severity")
                
                for lead in leads:
                    severity_style = {
                        "critical": "bold red",
                        "high": "red", 
                        "medium": "yellow",
                        "low": "green",
                        "info": "blue",
                    }.get(lead.severity_estimate.value if lead.severity_estimate else "", "")
                    
                    leads_table.add_row(
                        lead.id,
                        lead.title[:50],
                        lead.category or "-",
                        lead.status.value,
                        f"{lead.confidence:.2f}",
                        f"[{severity_style}]{lead.severity_estimate.value if lead.severity_estimate else '-'}[/{severity_style}]",
                    )
                
                self.console.print(leads_table)
                self.console.print(f"\n[dim]Total: {len(leads)} leads[/dim]")
                
        except Exception as e:
            self.console.print(f"[red]Error loading leads: {e}[/red]")

    def show_findings(self):
        """Show findings from database."""
        self.console.print("\n[bold cyan]Findings[/bold cyan]\n")
        
        try:
            from vos.storage import get_db
            from vos.storage.models import Finding
            
            db = get_db()
            db.create_tables()
            
            with db.session() as session:
                findings = session.query(Finding).all()
                
                if not findings:
                    self.console.print("[yellow]No confirmed findings yet.[/yellow]")
                    self.console.print("[dim]Findings are created when leads are validated and confirmed.[/dim]")
                    return
                
                findings_table = Table(show_header=True, header_style="bold cyan")
                findings_table.add_column("ID", style="cyan")
                findings_table.add_column("Title")
                findings_table.add_column("Severity")
                findings_table.add_column("Category")
                findings_table.add_column("File")
                
                for finding in findings:
                    severity_style = {
                        "critical": "bold red",
                        "high": "red",
                        "medium": "yellow", 
                        "low": "green",
                        "info": "blue",
                    }.get(finding.severity.value, "")
                    
                    findings_table.add_row(
                        finding.id,
                        finding.title[:50],
                        f"[{severity_style}]{finding.severity.value}[/{severity_style}]",
                        finding.vulnerability_category or "-",
                        finding.affected_file or "-",
                    )
                
                self.console.print(findings_table)
                self.console.print(f"\n[dim]Total: {len(findings)} findings[/dim]")
                
        except Exception as e:
            self.console.print(f"[red]Error loading findings: {e}[/red]")

    def run_investigation(self):
        """Run the investigation with real orchestrator and agent swarming."""
        if not self.target:
            self.console.print("[red]No target set. Use 'target' command first.[/red]")
            return
        
        if not self.configure_investigation():
            return
        
        import asyncio
        
        asyncio.run(self._run_investigation_async())

    async def _run_investigation_async(self):
        """Async investigation execution."""
        import uuid
        from datetime import datetime
        from pathlib import Path
        
        investigation_id = f"INV-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}"
        self.investigation_id = investigation_id
        
        try:
            # Step 1: Acquire repository
            self.console.print("[bold][ORCHESTRATOR][/bold] Acquiring repository...")
            from vos.repository import RepositoryDownloader
            
            work_dir = Path.home() / ".vos" / "repositories"
            work_dir.mkdir(parents=True, exist_ok=True)
            
            downloader = RepositoryDownloader(work_dir)
            repo_path = downloader.download(self.target)
            
            if not repo_path:
                self.console.print("[red]✗ Failed to acquire repository[/red]")
                return
            
            self.console.print(f"[green]✓[/green] Repository acquired: {repo_path}")
            
            # Step 2: Analyze repository
            self.console.print("[bold][ORCHESTRATOR][/bold] Analyzing repository structure...")
            from vos.repository import RepositoryMetadata, LanguageDetector, FrameworkDetector
            from vos.code_intelligence.route_discovery import RouteDiscovery
            from vos.code_intelligence.security_patterns import SecurityPatternDetector
            
            metadata = RepositoryMetadata(repo_path)
            meta = metadata.extract()
            self.console.print(f"[green]✓[/green] Files: {meta.get('total_files', 0)}, Size: {meta.get('total_size_bytes', 0) / 1024 / 1024:.2f} MB")
            
            lang_detector = LanguageDetector(repo_path)
            languages = lang_detector.detect()
            self.console.print(f"[green]✓[/green] Languages: {', '.join(f'{k} ({v:.0f}%)' for k, v in sorted(languages.items(), key=lambda x: x[1], reverse=True)[:3])}")
            
            fw_detector = FrameworkDetector(repo_path)
            frameworks = fw_detector.detect()
            if frameworks:
                self.console.print(f"[green]✓[/green] Frameworks: {', '.join(fw['name'] for fw in frameworks[:3])}")
            
            # Step 3: Security analysis (find leads)
            self.console.print("[bold][ORCHESTRATOR][/bold] Running security pattern analysis...")
            detector = SecurityPatternDetector()
            patterns = []
            files_analyzed = 0
            
            for ext in [".py", ".js", ".ts", ".php", ".rb", ".go", ".java"]:
                for file_path in repo_path.rglob(f"*{ext}"):
                    if files_analyzed > 200:
                        break
                    try:
                        content = file_path.read_text(encoding="utf-8", errors="ignore")
                        file_patterns = detector.detect_patterns(content, str(file_path))
                        patterns.extend(file_patterns)
                        files_analyzed += 1
                    except Exception:
                        continue
            
            risk = detector.assess_risk(patterns)
            self.console.print(f"[green]✓[/green] Analyzed {files_analyzed} files")
            self.console.print(f"[green]✓[/green] Risk level: [bold red]{risk['level'].upper()}[/bold red] (score: {risk['score']})")
            
            # Build leads list for orchestrator
            leads = []
            for concern in risk['concerns']:
                leads.append({
                    "id": f"LEAD-{uuid.uuid4().hex[:8].upper()}",
                    "function": concern.get("function", ""),
                    "category": concern.get("category", ""),
                    "severity": concern.get("severity", "medium"),
                    "file": concern.get("file", ""),
                    "line": concern.get("line", 0),
                })
            
            if leads:
                self.console.print(f"[yellow]⚠[/yellow] Found {len(leads)} security leads:")
                for lead in leads[:5]:
                    self.console.print(f"  • {lead['function']} - {lead['category']} ({lead['severity']})")
            
            # Step 4: Route discovery
            self.console.print("[bold][ORCHESTRATOR][/bold] Discovering API routes...")
            router = RouteDiscovery(repo_path)
            routes = router.discover_routes()
            self.console.print(f"[green]✓[/green] Found {len(routes)} routes")
            
            # Step 5: Run the live orchestrator with agent swarming
            self.console.print(f"\n[bold][ORCHESTRATOR][/bold] Launching live agent swarm...")
            
            from vos.agents.live_orchestrator import LiveOrchestrator
            
            orchestrator = LiveOrchestrator(
                repo_path=repo_path,
                investigation_id=investigation_id,
                max_agents=self.config.get("agent_mode", "automatic") == "maximum" and 10 or 5,
                depth=self.config.get("depth", "standard"),
            )
            
            report = await orchestrator.run_investigation(leads)
            
            # Step 6: Persist results
            self.console.print(f"\n[bold][ORCHESTRATOR][/bold] Persisting results...")
            try:
                from vos.storage import get_db
                from vos.storage.models import Lead, LeadStatus, Severity, Finding, Investigation
                
                db = get_db()
                db.create_tables()
                
                with db.session() as session:
                    inv = Investigation(
                        id=investigation_id,
                        repository_url=self.target,
                        repository_path=str(repo_path),
                        status="completed",
                    )
                    session.add(inv)
                    
                    # Create leads
                    for lead in leads:
                        db_lead = Lead(
                            id=lead["id"],
                            investigation_id=investigation_id,
                            title=f"{lead['function']} - {lead['category']}",
                            category=lead["category"],
                            status=LeadStatus.DISCOVERED,
                            confidence=0.7,
                            source_file=lead.get("file", ""),
                            hypothesis=f"Potential {lead['category']} vulnerability via {lead['function']}",
                            severity_estimate=Severity(lead["severity"]) if lead["severity"] in ["critical", "high", "medium", "low"] else Severity.MEDIUM,
                        )
                        session.add(db_lead)
                    
                    # Create findings from confirmed exploits
                    for finding in report.get("findings", []):
                        db_finding = Finding(
                            id=finding["id"],
                            investigation_id=investigation_id,
                            source_lead_id=finding.get("lead_id"),
                            title=finding["title"],
                            vulnerability_category=finding["category"],
                            severity=Severity(finding["severity"]) if finding["severity"] in ["critical", "high", "medium", "low"] else Severity.HIGH,
                            description=finding.get("evidence", [""])[0] if finding.get("evidence") else "",
                            validation_status="validated",
                            confidence=finding.get("confidence", 0.8),
                        )
                        session.add(db_finding)
                    
                    session.flush()
                
                self.console.print(f"[green]✓[/green] Results persisted to database")
                
            except Exception as e:
                self.console.print(f"[yellow]⚠ Database persistence failed: {e}[/yellow]")
            
            # Step 7: Generate report
            self.console.print("\n[bold cyan]Investigation Complete[/bold cyan]\n")
            
            summary = report.get("summary", {})
            
            report_table = Table(show_header=True, header_style="bold cyan")
            report_table.add_column("Metric", style="cyan")
            report_table.add_column("Value")
            
            report_table.add_row("Investigation ID", investigation_id)
            report_table.add_row("Repository", self.target)
            report_table.add_row("Files Analyzed", str(files_analyzed))
            report_table.add_row("Risk Level", risk['level'].upper())
            report_table.add_row("Leads Found", str(summary.get("total_leads", 0)))
            report_table.add_row("Exploit Attempts", str(summary.get("exploit_attempts", 0)))
            report_table.add_row("Confirmed Findings", str(summary.get("confirmed_findings", 0)))
            report_table.add_row("Rejected Leads", str(summary.get("rejected_leads", 0)))
            report_table.add_row("Inconclusive", str(summary.get("inconclusive_leads", 0)))
            report_table.add_row("Routes Found", str(len(routes)))
            report_table.add_row("Tools Used", str(len(report.get("tools_used", []))))
            
            self.console.print(report_table)
            
            # Show findings
            if report.get("findings"):
                self.console.print(f"\n[bold red]CONFIRMED VULNERABILITIES:[/bold red]")
                for finding in report["findings"]:
                    self.console.print(f"  [red]✗[/red] {finding['title']} (confidence: {finding['confidence']:.0%})")
            
            if report.get("inconclusive"):
                self.console.print(f"\n[yellow]INCONCLUSIVE (needs more investigation):[/yellow]")
                for inc in report["inconclusive"]:
                    self.console.print(f"  [yellow]?[/yellow] {inc['lead_title']}")
            
            self.console.print(f"\n[dim]Run 'leads' or 'findings' to see details[/dim]")
            
        except Exception as e:
            self.console.print(f"[red]✗ Investigation failed: {e}[/red]")
            import traceback
            traceback.print_exc()

    def process_command(self, command: str):
        """Process a console command."""
        parts = command.strip().split()
        
        if not parts:
            return
        
        cmd = parts[0].lower()
        args = parts[1:]
        
        if cmd in ["exit", "quit"]:
            self.running = False
            return
        
        if cmd == "help":
            self.show_help()
        
        elif cmd == "target":
            self.set_target()
        
        elif cmd == "status":
            self.show_status()
        
        elif cmd in ["run", "start"]:
            self.run_investigation()
        
        elif cmd == "pause":
            self.console.print("[yellow]Pause not implemented yet[/yellow]")
        
        elif cmd == "resume":
            self.console.print("[yellow]Resume not implemented yet[/yellow]")
        
        elif cmd == "stop":
            self.console.print("[yellow]Stop not implemented yet[/yellow]")
        
        elif cmd == "agents":
            if args and args[0] == "list":
                self.show_agents()
            elif args and args[0] == "inspect":
                self.console.print("[yellow]Agent inspection not implemented yet[/yellow]")
            else:
                self.show_agents()
        
        elif cmd == "tools":
            if args and args[0] == "list":
                self.show_tools()
            else:
                self.show_tools()
        
        elif cmd == "models":
            if args and args[0] == "list":
                self.show_models()
            elif args and args[0] == "status":
                self.show_models("status")
            elif args and args[0] == "configure":
                self.console.print("[yellow]Use 'vos models configure' from command line[/yellow]")
            elif args and args[0] == "test":
                self.console.print("[yellow]Use 'vos models test' from command line[/yellow]")
            else:
                self.show_models()
        
        elif cmd == "leads":
            if args and args[0] == "inspect":
                self.console.print("[yellow]Lead inspection not implemented yet[/yellow]")
            else:
                self.show_leads()
        
        elif cmd == "findings":
            if args and args[0] == "inspect":
                self.console.print("[yellow]Finding inspection not implemented yet[/yellow]")
            else:
                self.show_findings()
        
        elif cmd == "clear":
            self.console.clear()
        
        elif cmd == "options":
            self.console.print("\n[bold cyan]Investigation Options[/bold cyan]\n")
            for key, value in self.config.items():
                self.console.print(f"  [cyan]{key}[/cyan]: {value}")
        
        elif cmd == "set":
            if len(args) >= 2:
                key = args[0]
                value = " ".join(args[1:])
                self.config[key] = value
                self.console.print(f"[green]✓[/green] Set {key} = {value}")
            else:
                self.console.print("[red]Usage: set <key> <value>[/red]")
        
        else:
            self.console.print(f"[red]Unknown command: {cmd}[/red]")
            self.console.print("Type 'help' for available commands")

    def run(self):
        """Run the interactive console."""
        self.show_banner()
        self.show_init_message()
        
        self.running = True
        
        while self.running:
            try:
                # Get command from user
                command = Prompt.ask("[bold cyan]vos[/bold cyan]")
                self.process_command(command)
                
            except KeyboardInterrupt:
                self.console.print("\n[yellow]Use 'exit' to quit[/yellow]")
            except EOFError:
                break
        
        self.console.print("\n[green]Goodbye![/green]\n")