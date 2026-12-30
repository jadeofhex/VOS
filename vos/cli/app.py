"""Main CLI application for VOS."""

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax

from vos import __version__
from vos.config import get_config

app = typer.Typer(
    name="vos",
    help="VOID OF SOURCE - Autonomous Source-Code Security Research Platform",
    add_completion=False,
)
console = Console()

# Sub-applications
leads_app = typer.Typer(help="Manage security leads")
findings_app = typer.Typer(help="Manage confirmed findings")
agents_app = typer.Typer(help="Manage investigation agents")
knowledge_app = typer.Typer(help="Knowledge base operations")

app.add_typer(leads_app, name="leads")
app.add_typer(findings_app, name="findings")
app.add_typer(agents_app, name="agents")
app.add_typer(knowledge_app, name="knowledge")


def show_banner():
    """Display the VOS banner."""
    banner = """
 __     _____  ___
 \\ \\   / / _ \\/ __|
  \\ \\_/ / (_) \\__ \\
   \\___/ \\___/|___/

       VOID OF SOURCE

 Autonomous Source-Code Security Research
    """
    console.print(Panel(banner, style="bold cyan"))
    console.print(f"[dim]Version: {__version__}[/dim]\n")


@app.callback()
def callback():
    """VOS - Autonomous Source-Code Security Research Platform.

    With no arguments, VOS opens the Metasploit-style interactive console:
    /target sets the target, the guided setup picks scan intensity and
    capabilities, and the engine runs the full autonomous engagement.
    """
    if len(sys.argv) == 1:
        from vos.console import VOSConsole

        VOSConsole().run()
        raise typer.Exit()


@app.command()
def version():
    """Show version information."""
    console.print(f"VOS version: {__version__}")
    config = get_config()
    console.print(f"Database: {config.get('database.url')}")


@app.command()
def doctor():
    """Check system health and configuration."""
    console.print("[bold]VOS System Check[/bold]\n")

    config = get_config()

    # Check database
    console.print("[green]✓[/green] Database configured")

    # Check LLM providers
    llm_config = config.get("llm.providers", {})
    for provider, settings in llm_config.items():
        if settings.get("enabled"):
            console.print(f"[green]✓[/green] LLM Provider: {provider}")

    # Check storage directories
    storage = config.get("storage", {})
    for key, path in storage.items():
        if path:
            path_obj = Path(path).expanduser()
            if path_obj.exists():
                console.print(f"[green]✓[/green] {key}: {path}")
            else:
                console.print(f"[yellow]![/yellow] {key}: {path} (not created)")

    console.print("\n[bold green]System check complete[/bold green]")


@app.command()
def init():
    """Initialize VOS and create database."""
    from vos.storage import get_db

    console.print("Initializing VOS...")

    db = get_db()
    db.create_tables()

    console.print("[green]✓[/green] Database initialized")
    console.print("[green]✓[/green] VOS ready")


@app.command()
def analyze(
    source: str = typer.Argument(..., help="Repository URL, local path, or archive"),
    branch: Optional[str] = typer.Option(None, "--branch", "-b", help="Branch to analyze"),
    commit: Optional[str] = typer.Option(None, "--commit", "-c", help="Specific commit"),
    deep: bool = typer.Option(False, "--deep", "-d", help="Deep analysis mode"),
):
    """Analyze a repository for security vulnerabilities."""
    from vos.repository import (
        RepositoryDownloader,
        RepositoryMetadata,
        LanguageDetector,
        FrameworkDetector,
        DocumentationParser,
    )
    from vos.storage import get_db
    from vos.core import Orchestrator
    from pathlib import Path

    console.print(Panel(f"[bold]Analyzing:[/bold] {source}", title="VOS Analysis"))

    # Download/acquire repository
    config = get_config()
    work_dir = Path(config.get("storage.repositories_dir", "~/.vos/repositories")).expanduser()

    with console.status("[bold green]Downloading repository..."):
        downloader = RepositoryDownloader(work_dir)
        repo_path = downloader.download(source, branch=branch, commit=commit)

    if not repo_path:
        console.print("[red]✗[/red] Failed to acquire repository")
        raise typer.Exit(1)

    console.print(f"[green]✓[/green] Repository acquired: {repo_path}")

    # Extract metadata
    with console.status("[bold green]Extracting metadata..."):
        metadata_extractor = RepositoryMetadata(repo_path)
        metadata = metadata_extractor.extract()

    console.print(f"[green]✓[/green] Metadata extracted")
    console.print(f"  - Files: {metadata.get('total_files', 0)}")
    console.print(f"  - Size: {metadata.get('total_size_bytes', 0) / 1024 / 1024:.2f} MB")

    # Detect languages
    with console.status("[bold green]Detecting languages..."):
        lang_detector = LanguageDetector(repo_path)
        languages = lang_detector.detect()

    if languages:
        console.print(f"[green]✓[/green] Languages detected:")
        for lang, pct in sorted(languages.items(), key=lambda x: x[1], reverse=True)[:5]:
            console.print(f"  - {lang}: {pct:.1f}%")

    # Detect frameworks
    with console.status("[bold green]Detecting frameworks..."):
        fw_detector = FrameworkDetector(repo_path)
        frameworks = fw_detector.detect()

    if frameworks:
        console.print(f"[green]✓[/green] Frameworks detected:")
        for fw in frameworks[:3]:
            console.print(f"  - {fw['name']} (confidence: {fw['confidence']:.2f})")

    # Parse documentation
    with console.status("[bold green]Parsing documentation..."):
        doc_parser = DocumentationParser(repo_path)
        readme = doc_parser.parse_readme()

    if readme:
        console.print(f"[green]✓[/green] Documentation found")
        if readme.get("title"):
            console.print(f"  - Title: {readme['title']}")

    # Create investigation
    db = get_db()
    db.create_tables()

    with db.session() as session:
        orchestrator = Orchestrator(session, repo_path)

        investigation = orchestrator.create_investigation(
            repository_url=metadata.get("remote_url", source),
            repository_path=str(repo_path),
            branch=metadata.get("branch"),
            commit_sha=metadata.get("commit"),
        )

        console.print(f"\n[green]✓[/green] Investigation created: {investigation.id}")
        console.print(f"\n[bold cyan]Analysis complete![/bold cyan]")
        console.print(f"\nNext steps:")
        console.print(f"  1. Review leads: [cyan]vos leads list --investigation {investigation.id}[/cyan]")
        console.print(f"  2. View findings: [cyan]vos findings list --investigation {investigation.id}[/cyan]")


@leads_app.command("list")
def leads_list(
    investigation_id: Optional[str] = typer.Option(None, "--investigation", "-i", help="Filter by investigation"),
    status: Optional[str] = typer.Option(None, "--status", "-s", help="Filter by status"),
):
    """List leads."""
    from vos.storage import get_db
    from vos.storage.models import Lead, LeadStatus

    db = get_db()

    with db.session() as session:
        query = session.query(Lead)

        if investigation_id:
            query = query.filter(Lead.investigation_id == investigation_id)

        if status:
            try:
                lead_status = LeadStatus(status.lower())
                query = query.filter(Lead.status == lead_status)
            except ValueError:
                console.print(f"[red]Invalid status: {status}[/red]")
                raise typer.Exit(1)

        leads = query.all()

        if not leads:
            console.print("[yellow]No leads found[/yellow]")
            return

        table = Table(title="Leads")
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

        console.print(table)


@leads_app.command("show")
def leads_show(lead_id: str):
    """Show detailed lead information."""
    from vos.storage import get_db
    from vos.storage.models import Lead

    db = get_db()

    with db.session() as session:
        lead = session.query(Lead).filter(Lead.id == lead_id).first()

        if not lead:
            console.print(f"[red]Lead not found: {lead_id}[/red]")
            raise typer.Exit(1)

        console.print(Panel(f"[bold]{lead.title}[/bold]", title=f"Lead {lead.id}"))

        console.print(f"\n[bold]Status:[/bold] {lead.status.value}")
        console.print(f"[bold]Category:[/bold] {lead.category or '-'}")
        console.print(f"[bold]Confidence:[/bold] {lead.confidence:.2f}")
        console.print(f"[bold]Severity:[/bold] {lead.severity_estimate.value if lead.severity_estimate else '-'}")

        if lead.source_file:
            console.print(f"\n[bold]Source:[/bold] {lead.source_file}")
            if lead.source_function:
                console.print(f"[bold]Function:[/bold] {lead.source_function}")
            if lead.line_start:
                console.print(f"[bold]Lines:[/bold] {lead.line_start}-{lead.line_end}")

        if lead.hypothesis:
            console.print(f"\n[bold]Hypothesis:[/bold]")
            console.print(lead.hypothesis)


@findings_app.command("list")
def findings_list(
    investigation_id: Optional[str] = typer.Option(None, "--investigation", "-i", help="Filter by investigation"),
    severity: Optional[str] = typer.Option(None, "--severity", "-s", help="Filter by severity"),
):
    """List confirmed findings."""
    from vos.storage import get_db
    from vos.storage.models import Finding, Severity

    db = get_db()

    with db.session() as session:
        query = session.query(Finding)

        if investigation_id:
            query = query.filter(Finding.investigation_id == investigation_id)

        if severity:
            try:
                sev = Severity(severity.lower())
                query = query.filter(Finding.severity == sev)
            except ValueError:
                console.print(f"[red]Invalid severity: {severity}[/red]")
                raise typer.Exit(1)

        findings = query.all()

        if not findings:
            console.print("[yellow]No findings[/yellow]")
            return

        table = Table(title="Findings")
        table.add_column("ID", style="cyan")
        table.add_column("Title")
        table.add_column("Severity")
        table.add_column("Category")
        table.add_column("File")

        for finding in findings:
            severity_style = {
                "critical": "bold red",
                "high": "red",
                "medium": "yellow",
                "low": "green",
                "info": "blue",
            }.get(finding.severity.value, "")

            table.add_row(
                finding.id,
                finding.title[:50],
                f"[{severity_style}]{finding.severity.value}[/{severity_style}]",
                finding.vulnerability_category or "-",
                finding.affected_file or "-",
            )

        console.print(table)


@findings_app.command("show")
def findings_show(finding_id: str):
    """Show detailed finding information."""
    from vos.storage import get_db
    from vos.storage.models import Finding

    db = get_db()

    with db.session() as session:
        finding = session.query(Finding).filter(Finding.id == finding_id).first()

        if not finding:
            console.print(f"[red]Finding not found: {finding_id}[/red]")
            raise typer.Exit(1)

        severity_style = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "green",
            "info": "blue",
        }.get(finding.severity.value, "")

        console.print(Panel(
            f"[bold]{finding.title}[/bold]\n[{severity_style}]{finding.severity.value.upper()}[/{severity_style}]",
            title=f"Finding {finding.id}",
        ))

        console.print(f"\n[bold]Category:[/bold] {finding.vulnerability_category or '-'}")
        console.print(f"[bold]Confidence:[/bold] {finding.confidence:.2f}")

        if finding.affected_file:
            console.print(f"\n[bold]Location:[/bold] {finding.affected_file}")
            if finding.affected_function:
                console.print(f"[bold]Function:[/bold] {finding.affected_function}")

        if finding.description:
            console.print(f"\n[bold]Description:[/bold]")
            console.print(finding.description)

        if finding.root_cause:
            console.print(f"\n[bold]Root Cause:[/bold]")
            console.print(finding.root_cause)

        if finding.impact:
            console.print(f"\n[bold]Impact:[/bold]")
            console.print(finding.impact)

        if finding.remediation:
            console.print(f"\n[bold]Remediation:[/bold]")
            console.print(finding.remediation)


@agents_app.command("list")
def agents_list():
    """List the VOS agent roster (pipeline phases + specialist agents)."""
    from vos.orchestrator.graph_orchestrator import GraphOrchestrator, build_deep_scan

    graph = GraphOrchestrator()
    build_deep_scan(graph, "roster")

    table = Table(title="VOS Agent Roster — deep engagement pipeline")
    table.add_column("Agent", style="cyan")
    table.add_column("Type", style="green")
    table.add_column("Objective", max_width=64)
    for node in graph._nodes.values():
        table.add_row(node.id, node.agent_type, node.objective)
    console.print(table)

    specialists = Table(title="Specialist agents (embedded in phases)")
    specialists.add_column("Agent", style="magenta")
    specialists.add_column("Runs in", style="cyan")
    specialists.add_column("Role", max_width=72)
    for name, phase, role in [
        ("IntegratedTester", "static_analysis / dynamic_test",
         "Pattern-based static analysis + real exploit execution against live targets"),
        ("ExploitReasoning (LLM brain)", "exploit_dev",
         "Reasons about each candidate finding and designs the decisive test"),
        ("ZeroDayCrafter (LLM)", "zeroday_synthesis",
         "Synthesizes novel exploit variants from the finding's logic"),
        ("CVE knowledge matcher + ML scorer", "kb_matching",
         "454K-CVE database search + instant local ML type/severity assessment"),
        ("FalsePositiveConfirmor", "fp_review",
         "Prosecutor/defender/arbiter debate; re-analyzes confirmed severity; catches PoC gaps"),
        ("AttackChainAssembler", "fp_review / reporting",
         "Kill-chain assembly from confirmed findings + evidence-gap analysis"),
        ("DockerTargetManager", "docker_launch",
         "Launches and health-checks target containers; isolates dynamic testing"),
    ]:
        specialists.add_row(name, phase, role)
    console.print(specialists)


@knowledge_app.command("status")
def knowledge_status():
    """Show knowledge base + trained ML model status."""
    import sqlite3

    from vos.knowledge.model_trainer import DEFAULT_DB, load_models_meta

    table = Table(title="Vulnerability Knowledge Base")
    table.add_column("Table", style="cyan")
    table.add_column("Rows", justify="right", style="green")
    if DEFAULT_DB.exists():
        conn = sqlite3.connect(f"file:{DEFAULT_DB}?mode=ro", uri=True)
        try:
            for tbl in ("cve_entries", "exploit_entries", "cwe_entries", "cve_exploit_map"):
                try:
                    n = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
                    table.add_row(tbl, f"{n:,}")
                except sqlite3.Error:
                    table.add_row(tbl, "n/a")
        finally:
            conn.close()
        table.add_row("db_file", f"{DEFAULT_DB} ({DEFAULT_DB.stat().st_size / 1e6:.0f} MB)")
    else:
        table.add_row("db_file", f"[red]missing: {DEFAULT_DB}[/red]")
    console.print(table)

    meta = load_models_meta()
    if not meta:
        console.print(
            "\n[yellow]No ML models trained yet. Run:[/yellow] "
            "[bold]vos knowledge train[/bold]"
        )
        return

    models_table = Table(title="Trained Local ML Models")
    models_table.add_column("Model", style="cyan")
    models_table.add_column("Train rows", justify="right")
    models_table.add_column("Holdout acc", justify="right")
    models_table.add_column("Macro F1", justify="right")
    models_table.add_column("Trained (UTC)", style="green")
    models_table.add_column("Notes", style="yellow")
    for key in ("type", "severity", "exploitability"):
        entry = meta.get(key)
        if not entry:
            continue
        notes = []
        if entry.get("weak_signal"):
            notes.append("[red]weak signal[/red]")
        if entry.get("holdout_pr_auc") is not None:
            notes.append(f"PR-AUC {entry['holdout_pr_auc']}")
        if entry.get("positive_recall") is not None:
            notes.append(f"pos-recall {entry['positive_recall']}")
        models_table.add_row(
            key,
            f"{entry.get('n_train', 0):,}",
            str(entry.get("holdout_accuracy", "n/a")),
            str(entry.get("holdout_macro_f1", "n/a")),
            str(entry.get("trained_at", "?"))[:19].replace("T", " "),
            ", ".join(notes) or "-",
        )
    console.print(models_table)


@knowledge_app.command("train")
def knowledge_train(
    models: str = typer.Option(
        "type,severity,exploitability", "--models", "-m",
        help="Comma-separated subset of: type,severity,exploitability",
    ),
    limit: Optional[int] = typer.Option(
        None, "--limit", help="Cap scanned rows (smoke training)"
    ),
    epochs: int = typer.Option(2, "--epochs", "-e", help="Training passes over the data"),
):
    """Train local ML models on the CVE knowledge base (CPU-only, memory-safe)."""
    from rich.progress import Progress, SpinnerColumn, TextColumn

    from vos.knowledge.model_trainer import train_all

    keys = [m.strip() for m in models.split(",") if m.strip()]
    valid = ("type", "severity", "exploitability")
    bad = [k for k in keys if k not in valid]
    if bad or not keys:
        console.print(f"[red]Invalid model selection: {bad or keys} (use: {', '.join(valid)})[/red]")
        raise typer.Exit(1)

    console.print(
        Panel(
            f"Training local ML models on the vulnerability knowledge base\n\n"
            f"Models: [cyan]{', '.join(keys)}[/cyan]\n"
            f"Epochs: [cyan]{epochs}[/cyan]   Row limit: [cyan]{limit or 'all'}[/cyan]\n"
            f"Streaming chunks, constant memory — safe on 8 GB RAM / CPU-only.",
            border_style="cyan",
        )
    )

    results: dict = {}
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]{task.description}"),
        transient=True,
    ) as prog:
        task = prog.add_task("starting...", total=None)

        def _on_progress(seen: int, n_train: int, n_hold: int) -> None:
            prog.update(
                task,
                description=(
                    f"scanned {seen:,} rows | trained on {n_train:,} | "
                    f"holdout {n_hold:,}"
                ),
            )

        try:
            results = train_all(tuple(keys), limit=limit, epochs=epochs, progress=_on_progress)
        except Exception as exc:
            console.print(f"[red]Training failed: {exc}[/red]")
            raise typer.Exit(1)

    summary = Table(title="Training Results (held-out 10%)")
    summary.add_column("Model", style="cyan")
    summary.add_column("Train rows", justify="right")
    summary.add_column("Accuracy", justify="right", style="green")
    summary.add_column("Macro F1", justify="right")
    summary.add_column("Seconds", justify="right")
    for key, metrics in results.items():
        summary.add_row(
            key,
            f"{metrics.get('n_train', 0):,}",
            str(metrics.get("holdout_accuracy", "n/a")),
            str(metrics.get("holdout_macro_f1", "n/a")),
            str(metrics.get("train_seconds", "?")),
        )
    console.print(summary)

    for key, metrics in results.items():
        if key == "exploitability":
            if metrics.get("holdout_pr_auc") is not None:
                console.print(
                    f"  exploitability PR-AUC: [bold]{metrics['holdout_pr_auc']}[/bold] "
                    f"(positive recall {metrics.get('positive_recall')}, "
                    f"precision {metrics.get('positive_precision')})"
                )
            if metrics.get("weak_signal"):
                console.print(
                    "  [yellow]note: exploitability is a rare-class signal "
                    "(~1.2% positives); treated as a weak prioritization hint, "
                    "not as proof.[/yellow]"
                )
    console.print("\n[green]Models saved to ~/.vos/models/ — the pipeline scores findings with them automatically.[/green]")


@knowledge_app.command("classify")
def knowledge_classify(
    text: str = typer.Argument(..., help="Vulnerability description or code snippet to classify"),
):
    """Instantly classify text with the trained local models (no LLM)."""
    from vos.knowledge.ml_scorer import models_available, score_text

    if not models_available():
        console.print(
            "[yellow]No trained models found. Run:[/yellow] [bold]vos knowledge train[/bold]"
        )
        raise typer.Exit(1)

    assessment = score_text(text)
    if not assessment:
        console.print("[red]Could not score the input.[/red]")
        raise typer.Exit(1)

    if "type" in assessment:
        t = assessment["type"]
        console.print(f"[bold]Vulnerability type:[/bold] {t['label']} ({t['confidence']:.0%})")
        for alt in t["top3"][1:]:
            console.print(f"  [dim]alt: {alt['label']} ({alt['confidence']:.0%})[/dim]")
    if "severity" in assessment:
        s = assessment["severity"]
        console.print(f"[bold]Severity:[/bold] {s['label']} ({s['confidence']:.0%})")
    if "exploitability" in assessment:
        e = assessment["exploitability"]
        verdict = "public exploit likely" if e.get("positive") else "no public exploit signal"
        console.print(f"[bold]Exploitability:[/bold] {verdict} ({e['confidence']:.0%})")


@knowledge_app.command("search")
def knowledge_search(
    query: str = typer.Argument(..., help="Search terms (CVE id, product, keyword)"),
    limit: int = typer.Option(5, "--limit", "-n", help="Max results per section"),
):
    """Search the CVE + exploit knowledge base."""
    from vos.knowledge.cve_database import CVEDatabase

    try:
        db = CVEDatabase()
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    cves = db.search_cves(query, limit=limit)
    if cves:
        table = Table(title=f"CVE matches for '{query}'")
        table.add_column("CVE", style="cyan")
        table.add_column("Severity", style="red")
        table.add_column("CWEs")
        table.add_column("Description", max_width=70)
        for cve in cves:
            table.add_row(
                cve.cve_id,
                str(cve.severity or ""),
                ", ".join(cve.cwes[:2]) if cve.cwes else "-",
                str(cve.description or "")[:140],
            )
        console.print(table)
    else:
        console.print("[yellow]No CVE matches.[/yellow]")

    exploits = db.search_exploits(query, limit=limit)
    if exploits:
        etable = Table(title=f"Exploit matches for '{query}'")
        etable.add_column("Exploit ID", style="cyan")
        etable.add_column("CVE")
        etable.add_column("Type")
        etable.add_column("Platform")
        etable.add_column("Title", max_width=60)
        for ex in exploits:
            etable.add_row(
                str(ex.exploit_id or ""),
                str(ex.cve_id or "")[:24],
                str(ex.exploit_type or "")[:20],
                str(ex.platform or "")[:20],
                str(ex.title or "")[:120],
            )
        console.print(etable)
    else:
        console.print("[yellow]No exploit matches.[/yellow]")


@knowledge_app.command("osv")
def knowledge_osv(
    path: str = typer.Argument(..., help="Repository path (scans Cargo.lock, requirements.txt, go.mod, package-lock.json)"),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output"),
):
    """Scan locked dependencies against OSV.dev advisories (RustSec/GHSA/PYSEC/Go)."""
    import json as _json
    import re as _re

    from vos.knowledge.osv_scanner import scan_repository

    with console.status("[cyan]Querying OSV.dev…[/cyan]"):
        findings, summary = scan_repository(path)

    if as_json:
        typer.echo(_json.dumps({"summary": summary, "findings": findings}, indent=2, default=str))
        return

    table = Table(title=f"OSV advisory scan — {path}")
    table.add_column("Package", style="cyan")
    table.add_column("Version")
    table.add_column("Advisory", style="red")
    table.add_column("Severity")
    table.add_column("Summary", max_width=60)
    for f in findings:
        m = _re.match(r'(\S+) = "(.+)"', f.get("vulnerable_code", ""))
        name, ver = (m.group(1), m.group(2)) if m else ("?", "?")
        table.add_row(
            name, ver,
            f.get("id", "").replace("FIND-OSV-", ""),
            f.get("severity", ""),
            f.get("security_impact", "")[:120],
        )
    console.print(table)
    console.print(
        f"[dim]status={summary.get('status')} "
        f"locked_deps={summary.get('lock_dependencies')} "
        f"advisories={summary.get('osv_advisories')}[/dim]"
    )
    if summary.get("status") == "unreachable":
        console.print("[yellow]OSV API unreachable — scan degraded, no findings reported.[/yellow]")
    elif not findings and summary.get("status") == "ok":
        console.print("[green]No advisories for locked dependencies.[/green]")


# Models configuration commands
models_app = typer.Typer(help="Configure LLM models and providers")
app.add_typer(models_app, name="models")


@models_app.command("list")
def models_list(
    discover: bool = typer.Option(False, "--discover", "-d", help="Discover available models from providers"),
):
    """List available LLM providers and models."""
    from vos.llm import LLMRouter

    router = LLMRouter()
    providers = router.list_providers()

    if not providers:
        console.print("[yellow]No LLM providers configured[/yellow]")
        console.print("\nConfigure providers using:")
        console.print("  vos models configure")
        return

    table = Table(title="Configured LLM Providers")
    table.add_column("Provider", style="cyan")
    table.add_column("Model")
    table.add_column("Status")

    for provider_name in providers:
        provider = router.get_provider(provider_name)
        if provider:
            table.add_row(
                provider_name,
                provider.model,
                "[green]✓ Active[/green]",
            )

    console.print(table)

    if discover:
        console.print("\n[bold]Discovering available models...[/bold]\n")
        import asyncio
        from vos.llm.model_discovery import discover_openrouter_models, discover_nvidia_models, discover_groq_models
        
        async def discover_all():
            # OpenRouter
            if "openrouter" in providers:
                api_key = os.environ.get("OPENROUTER_API_KEY")
                if api_key:
                    console.print("[bold]OpenRouter models:[/bold]")
                    models = await discover_openrouter_models(api_key)
                    for model in models[:20]:  # Show first 20
                        console.print(f"  • {model['id']}")
                    if len(models) > 20:
                        console.print(f"  ... and {len(models) - 20} more")
                    console.print()
            
            # NVIDIA
            if "nvidia" in providers:
                api_key = os.environ.get("NVIDIA_API_KEY")
                if api_key:
                    console.print("[bold]NVIDIA NIM models:[/bold]")
                    models = await discover_nvidia_models(api_key)
                    for model in models[:20]:
                        console.print(f"  • {model['id']}")
                    console.print()
            
            # Groq
            if "groq" in providers:
                api_key = os.environ.get("GROQ_API_KEY")
                if api_key:
                    console.print("[bold]Groq models:[/bold]")
                    models = await discover_groq_models(api_key)
                    for model in models[:20]:
                        console.print(f"  • {model['id']}")
                    console.print()
        
        asyncio.run(discover_all())

    console.print("\n[bold]Available providers:[/bold]")
    console.print("  • openai (GPT-4, GPT-4-turbo, GPT-3.5)")
    console.print("  • anthropic (Claude 3 family)")
    console.print("  • openrouter (Multiple models)")
    console.print("  • nvidia (NVIDIA NIM)")
    console.print("  • grok (xAI Grok)")
    console.print("  • groq (Ultra-fast inference)")
    console.print("  • local (Ollama/LM Studio)")
    console.print("  • free (Local models)")


@models_app.command("configure")
def models_configure(
    provider: str = typer.Argument(None, help="Provider name (skip for interactive mode)"),
):
    """Configure an LLM provider (interactive mode if no provider specified)."""
    if provider is None:
        # Interactive mode
        _interactive_model_setup()
        return

    # Non-interactive mode (legacy)
    from vos.config import get_config

    config = get_config()

    # Provider configurations
    provider_configs = {
        "openai": {
            "api_key_env": "OPENAI_API_KEY",
            "default_model": "gpt-4",
        },
        "anthropic": {
            "api_key_env": "ANTHROPIC_API_KEY",
            "default_model": "claude-3-5-sonnet-20241022",
        },
        "openrouter": {
            "api_key_env": "OPENROUTER_API_KEY",
            "default_model": "openai/gpt-4",
        },
        "nvidia": {
            "api_key_env": "NVIDIA_API_KEY",
            "default_model": "qwen/qwen4-35b-a3b",
        },
        "grok": {
            "api_key_env": "XAI_API_KEY",
            "default_model": "grok-beta",
        },
        "groq": {
            "api_key_env": "GROQ_API_KEY",
            "default_model": "llama-3.1-70b-versatile",
        },
        "local": {
            "api_key_env": "",
            "default_model": "llama3.1",
        },
        "free": {
            "api_key_env": "",
            "default_model": "llama3.1",
        },
    }

    if provider not in provider_configs:
        console.print(f"[red]Unknown provider: {provider}[/red]")
        console.print(f"Available: {', '.join(provider_configs.keys())}")
        raise typer.Exit(1)

    provider_config = provider_configs[provider]

    # Update configuration
    if "llm" not in config.data:
        config.data["llm"] = {"providers": {}}

    if "providers" not in config.data["llm"]:
        config.data["llm"]["providers"] = {}

    config.data["llm"]["providers"][provider] = {
        "enabled": True,
        "api_key_env": provider_config["api_key_env"],
        "model": provider_config["default_model"],
    }

    # Set as default if not set
    if "default_provider" not in config.data["llm"]:
        config.data["llm"]["default_provider"] = provider

    # Save configuration
    config.save()

    console.print(f"[green]✓[/green] Configured {provider}")
    console.print(f"  Model: {provider_config['default_model']}")
    console.print(f"  API Key Env: {provider_config['api_key_env']}")

    if provider_config["api_key_env"]:
        console.print(f"\n[bold]Next step:[/bold]")
        console.print(f"  Set your API key: export {provider_config['api_key_env']}=your-key-here")


def _interactive_model_setup():
    """Interactive model setup wizard."""
    from vos.config import get_config

    config = get_config()
    # Use the global Rich console, not the typer prompt
    rich_console = Console()

    providers = [
        ("OpenAI", "openai", "GPT-4, GPT-4-turbo, GPT-3.5", "OPENAI_API_KEY"),
        ("Anthropic", "anthropic", "Claude 3 family", "ANTHROPIC_API_KEY"),
        ("OpenRouter", "openrouter", "Multiple model access", "OPENROUTER_API_KEY"),
        ("NVIDIA NIM", "nvidia", "Llama, Mistral, etc.", "NVIDIA_API_KEY"),
        ("Groq", "groq", "Ultra-fast inference (Llama, Mixtral)", "GROQ_API_KEY"),
        ("Grok (xAI)", "grok", "Grok models", "XAI_API_KEY"),
        ("Local (Ollama)", "local", "Local Ollama/LM Studio (no API key)", None),
        ("Free/Local", "free", "Free local models", None),
    ]

    rich_console.print("\n[bold cyan]VOS Model Configuration Wizard[/bold cyan]\n")
    rich_console.print("Available providers:\n")

    for i, (name, _, desc, _) in enumerate(providers, 1):
        rich_console.print(f"  [cyan]{i}.[/cyan] {name:20} - {desc}")

    rich_console.print(f"\n  [cyan]0.[/cyan] Done / Exit")

    max_choice = len(providers)
    while True:
        choice = typer.prompt(f"\nSelect provider (0-{max_choice})", default="0")

        try:
            choice_idx = int(choice)
        except ValueError:
            console.print("[red]Invalid choice[/red]")
            continue

        if choice_idx == 0:
            break

        if choice_idx < 1 or choice_idx > len(providers):
            rich_console.print("[red]Invalid choice[/red]")
            continue

        name, provider_id, _, api_key_env = providers[choice_idx - 1]

        rich_console.print(f"\n[bold]Configuring {name}[/bold]")

        # Get API key if needed
        api_key = None
        if api_key_env:
            api_key = typer.prompt(f"Enter your {name} API key", hide_input=True, default="")

            if not api_key:
                rich_console.print("[yellow]No API key provided, skipping[/yellow]")
                continue

            # Store API key in config for persistence
            config.data["llm"]["providers"][provider_id] = config.data["llm"]["providers"].get(provider_id, {})
            config.data["llm"]["providers"][provider_id]["api_key"] = api_key
            # Also set in environment for this session
            import os
            os.environ[api_key_env] = api_key
            rich_console.print(f"[green]✓[/green] API key stored securely in VOS config")

        # Configure provider
        if "llm" not in config.data:
            config.data["llm"] = {"providers": {}}

        if "providers" not in config.data["llm"]:
            config.data["llm"]["providers"] = {}

        # Default models
        default_models = {
            "openai": "gpt-4",
            "anthropic": "claude-3-5-sonnet-20241022",
            "openrouter": "openai/gpt-4",
            "nvidia": "qwen/qwen4-35b-a3b",
            "grok": "grok-beta",
            "groq": "llama-3.1-70b-versatile",
            "local": "llama3.1",
            "free": "llama3.1",
        }

        # Get model from user or use default
        default_model = default_models.get(provider_id, "")
        model = typer.prompt(f"Enter model (or press Enter for default: {default_model})", default=default_model)

        config.data["llm"]["providers"][provider_id] = {
            "enabled": True,
            "api_key_env": api_key_env or "",
            "model": model,
        }

        # Set as default if not set
        if "default_provider" not in config.data["llm"]:
            config.data["llm"]["default_provider"] = provider_id

        rich_console.print(f"[green]✓[/green] Configured {name} with model: {model}")

    # Save configuration
    if config.data.get("llm", {}).get("providers"):
        config.save()
        rich_console.print("\n[green]✓[/green] Configuration saved")
    else:
        rich_console.print("\n[yellow]No providers configured[/yellow]")


@models_app.command("test")
def models_test(
    provider: str = typer.Argument(None, help="Provider to test (default: all)"),
    model: Optional[str] = typer.Option(
        None, "--model", "-m",
        help="Override the configured model for this test (single provider only)",
    ),
):
    """Test LLM provider connections."""
    import asyncio
    import os

    from vos.config import get_config
    from vos.llm import LLMRouter
    from vos.llm.registry import get_registry

    router = LLMRouter()
    # Reasoning models (NVIDIA/groq families) spend tiny max_tokens budgets
    # on hidden reasoning and return empty content — 512 gives the test
    # prompt real headroom. NVIDIA's free tier fluctuates between 30s and
    # 115s+ for a trivial prompt: 330s patience (above the provider's own
    # 300s request timeout).
    TEST_MAX_TOKENS = 512
    TEST_TIMEOUT = 330.0

    def _resolve_api_key(name: str) -> str:
        cfg = get_config()
        env_var = cfg.get(f"llm.providers.{name}.api_key_env", "") or ""
        key = os.environ.get(env_var) if env_var else ""
        if not key:
            key = cfg.get(f"llm.providers.{name}.api_key", "") or ""
        return str(key)

    async def test_provider(name: str):
        try:
            if model:
                # Direct provider construction with the model override —
                # verifies the provider code path even when the configured
                # model is unavailable.
                provider_obj = get_registry().create_provider(
                    name=name, api_key=_resolve_api_key(name), model=model,
                )
                if provider_obj is None:
                    raise RuntimeError(
                        f"could not construct provider '{name}' with model '{model}'"
                    )
                response = await asyncio.wait_for(
                    provider_obj.generate(
                        prompt="Say 'Hello from VOS!' in one word.",
                        max_tokens=TEST_MAX_TOKENS,
                    ),
                    timeout=TEST_TIMEOUT,
                )
                label = f"{name} ({model})"
            else:
                response = await asyncio.wait_for(
                    router.generate(
                        prompt="Say 'Hello from VOS!' in one word.",
                        provider=name,
                        max_tokens=TEST_MAX_TOKENS,
                    ),
                    timeout=TEST_TIMEOUT,
                )
                label = name
            console.print(f"[green]✓[/green] {label}: {response.content[:50]}")
            return True
        except asyncio.TimeoutError:
            console.print(f"[red]✗[/red] {name}: timed out after {TEST_TIMEOUT:.0f}s")
            return False
        except Exception as e:
            console.print(f"[red]✗[/red] {name}: {str(e)[:120]}")
            return False

    async def test_all():
        providers = router.list_providers()

        if not providers:
            console.print("[yellow]No providers configured[/yellow]")
            return

        console.print(f"Testing {len(providers)} provider(s)...\n")

        results = {}
        for provider_name in providers:
            results[provider_name] = await test_provider(provider_name)

        # Summary
        console.print(f"\n[bold]Summary:[/bold]")
        successful = sum(1 for v in results.values() if v)
        console.print(f"  Successful: {successful}/{len(results)}")

    if provider:
        asyncio.run(test_provider(provider))
    else:
        asyncio.run(test_all())


@app.command("god")
def god_command(
    target: str = typer.Argument(..., help="Repository path, local directory, or Git URL"),
    scan_type: str = typer.Option("deep", "--scan", "-s", help="Scan type: quick | standard | deep"),
    target_url: str = typer.Option("", "--url", help="Already-running target URL (skips Docker launch)"),
    target_name: str = typer.Option("", "--name", help="Explicit target name (e.g. juice-shop)"),
    no_docker: bool = typer.Option(False, "--no-docker", help="Disable Docker launch and dynamic testing"),
    research: bool = typer.Option(
        False, "--research", "-r",
        help="Enable the autonomous internet research phase (NVD advisories + public PoC hunting)",
    ),
    no_zeroday: bool = typer.Option(
        False, "--no-zeroday",
        help="Disable zero-day synthesis even for deep scans",
    ),
    delete_repo: bool = typer.Option(
        False, "--delete-repo",
        help="Delete the VOS-managed target repository after the assessment",
    ),
    keep_repo: bool = typer.Option(
        False, "--keep-repo",
        help="Keep the repository even if post-assessment cleanup is enabled",
    ),
):
    """Run VOS God Mode: full autonomous engagement (recon -> static -> KB -> exploit -> Docker -> dynamic -> validation -> report)."""
    import asyncio
    import subprocess

    if scan_type not in ("quick", "standard", "deep"):
        console.print(f"[red]Invalid scan type: {scan_type} (use quick, standard, or deep)[/red]")
        raise typer.Exit(1)

    target_path = Path(target).expanduser()
    inferred_name = target_name
    if not target_path.exists():
        repo_name = target.rstrip("/").split("/")[-1]
        if repo_name.endswith(".git"):
            repo_name = repo_name[:-4]
        inferred_name = inferred_name or repo_name
        repo_root = Path.home() / ".vos" / "repositories"
        repo_root.mkdir(parents=True, exist_ok=True)
        target_path = repo_root / inferred_name
        if not target_path.exists():
            console.print(f"[cyan]Cloning {target} ...[/cyan]")
            clone = subprocess.run(
                ["git", "clone", "--depth", "1", target, str(target_path)],
                capture_output=True, text=True, timeout=600,
            )
            if clone.returncode != 0:
                console.print(f"[red]Clone failed: {clone.stderr[:400]}[/red]")
                raise typer.Exit(1)

    target_name = inferred_name or target_path.name

    from vos.god_mode import VOSEngine, GodModeConfig

    console.print(Panel(
        f"[bold]VOS God Mode[/bold]\n\n"
        f"Target: [cyan]{target_path}[/cyan]\n"
        f"Name:   {target_name}\n"
        f"Scan:   {scan_type}\n"
        f"Docker: {not no_docker}",
        border_style="cyan",
    ))

    if delete_repo and keep_repo:
        console.print("[red]--delete-repo and --keep-repo are mutually exclusive[/red]")
        raise typer.Exit(1)

    engine = VOSEngine(GodModeConfig(
        use_docker=not no_docker,
        enable_research=research,
        enable_zero_day=(False if no_zeroday else None),
    ))
    engine.delete_repo_override = True if delete_repo else (False if keep_repo else None)
    engine.initialize()
    result = asyncio.run(engine.run_engagement(
        target_path=str(target_path),
        target_name=target_name,
        target_url=target_url,
        scan_type=scan_type,
    ))

    if not result.success and result.state is None:
        console.print(f"[red]Engagement failed: {result.errors}[/red]")
        raise typer.Exit(1)

    state = result.state
    fp_review = (getattr(state, "phase_results", None) or {}).get("fp_review") or {}
    fp_line = ""
    if fp_review.get("status") == "completed":
        fp_line = (
            f"FP review:         {fp_review.get('reviewed', 0)} reviewed, "
            f"{fp_review.get('false_positives', 0)} false positives, "
            f"{fp_review.get('severity_adjusted', 0)} severity-adjusted\n"
        )
        confirmations = fp_review.get("confirmations") or {}
        if confirmations and not confirmations.get("error"):
            fp_line += (
                f"Confirmations:     {confirmations.get('confirmed', 0)} confirmed, "
                f"{confirmations.get('dismissed', 0)} dismissed, "
                f"{confirmations.get('untested', 0)} untested\n"
            )
    console.print(Panel(
        f"[bold]Engagement Complete[/bold]\n\n"
        f"Static findings:   {len(state.static_findings)}\n"
        f"Dynamic tests:     {len(state.dynamic_findings)}\n"
        f"Confirmed vulns:   {len(state.confirmed_vulnerabilities)}\n"
        f"{fp_line}"
        f"Duration:          {state.duration_seconds:.1f}s\n"
        f"Report:            {state.metadata.get('report_path', 'n/a')}",
        border_style="green" if result.success else "yellow",
    ))

    attack_chains = getattr(state, "attack_chains", None) or []
    if attack_chains:
        console.print(
            f"[magenta]Attack chains:[/magenta] {len(attack_chains)} kill chain(s) "
            f"assembled from confirmed findings "
            f"(top severity: {attack_chains[0].get('combined_severity', '?')})"
        )
    for fp_entry in fp_review.get("false_positive_findings") or []:
        console.print(
            f"[yellow]FP review:[/yellow] excluded "
            f"{fp_entry.get('vuln_id') or fp_entry.get('vuln_name')} at "
            f"{Path(fp_entry.get('file_path', '?')).name}:"
            f"{fp_entry.get('line_number')} as false positive"
        )
    for review in fp_review.get("reviews") or []:
        if review.get("severity_changed"):
            console.print(
                f"[cyan]FP review:[/cyan] {review.get('vuln_id')} severity "
                f"{review.get('original_severity')} → {review.get('confirmed_severity')}"
            )

    # Phase timings — where the engagement actually spent its time
    nodes = getattr(getattr(engine, "orchestrator", None), "_nodes", None) or {}
    timing_rows = [
        (node.id, node.duration_seconds)
        for node in nodes.values()
        if node.duration_seconds
    ]
    if timing_rows:
        timing = Table(title="Phase Timings", show_lines=False)
        timing.add_column("Phase", style="cyan")
        timing.add_column("Seconds", justify="right", style="green")
        for phase_id, seconds in timing_rows:
            timing.add_row(phase_id, f"{seconds:.1f}")
        console.print(timing)

    if state.confirmed_vulnerabilities:
        table = Table(title="Confirmed Vulnerabilities")
        table.add_column("Type", style="red")
        table.add_column("Severity", style="bold")
        table.add_column("Location", style="cyan")
        table.add_column("Exploit", style="yellow")
        table.add_column("Evidence", style="white")
        severity_styles = {
            "critical": "bold red", "high": "red",
            "medium": "yellow", "low": "blue", "info": "dim",
        }
        for vuln in state.confirmed_vulnerabilities:
            exploit = vuln.get("exploit", {}) or {}
            evidence = "; ".join(vuln.get("exploitation_evidence", []) or [])[:120]
            location = f"{Path(vuln.get('file_path', '?')).name}:{vuln.get('line_number', 0)}"
            severity = str(vuln.get("severity", "")).lower()
            table.add_row(
                str(vuln.get("vuln_id", "?")),
                severity.upper() or "?",
                location,
                f"{exploit.get('method', '?')} {exploit.get('endpoint', '?')}",
                evidence,
                style=severity_styles.get(severity),
            )
        console.print(table)

    if result.errors:
        console.print(f"[yellow]Errors: {result.errors}[/yellow]")
        raise typer.Exit(1)


@app.command("console")
def console_command():
    """Launch interactive VOS console (Metasploit-style)."""
    from vos.console import VOSConsole
    
    console_app = VOSConsole()
    console_app.run()


@app.command("probe")
def probe_cmd(
    repo: str = typer.Argument(..., help="Target repository (source scanned for endpoint seams; binary auto-detected or --binary)"),
    command: list[str] = typer.Option(None, "--command", "-c", help="Command argv to probe (repeatable), e.g. -c 'orders list --json'"),
    binary: str = typer.Option(None, "--binary", "-b", help="Explicit target binary path"),
    mode: list[str] = typer.Option(None, "--mode", "-m", help="Payload mode (repeatable): normal terminal_injection huge_body type_confusion huge_integers malformed_json"),
    env_override: list[str] = typer.Option(None, "--env", "-e", help="Seam env override KEY=URL (repeatable)"),
    timeout: float = typer.Option(30.0, "--timeout", "-t"),
    huge_mb: int = typer.Option(64, "--huge-mb", help="Size of huge_body payload in MB"),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output"),
):
    """Dynamic hostile-backend probe: seam discovery -> mock API -> payload matrix -> classification."""
    import json as _json
    import shlex
    from pathlib import Path as _Path

    from vos.agents.hostile_probe import format_report, run_probe

    commands = [shlex.split(c) for c in (command or [])]
    if not commands:
        console.print("[red]No --command given. Example: vos probe ~/repos/app -c 'orders list --json'[/red]")
        raise typer.Exit(2)
    seam_env: dict[str, str] = {}
    for e in (env_override or []):
        if "=" in e:
            k, v = e.split("=", 1)
            seam_env[k] = v
    modes = tuple(mode) if mode else ("terminal_injection", "type_confusion", "huge_integers", "malformed_json")

    with console.status("[cyan]Discovering seams + probing hostile backend…[/cyan]"):
        probe = run_probe(
            repo, commands, modes=modes, binary=binary,
            seam_env=seam_env or None, timeout=timeout, huge_mb=huge_mb,
        )

    if as_json:
        typer.echo(_json.dumps(probe, indent=2, default=str))
        return

    console.print(format_report(probe, target_name=_Path(repo).name))
    results = probe.get("results") or []
    leaks = [r for r in results if str(r.get("verdict", "")).startswith("LEAKED")]
    crashes = [r for r in results if r.get("verdict") == "CRASHED"]
    if leaks or crashes:
        console.print(f"[red bold]{len(leaks)} escape leak(s), {len(crashes)} crash(es) — evidence above.[/red bold]")
    else:
        console.print("[green]No leaks or crashes in the probe matrix.[/green]")


def main():
    """Main entry point: bare `vos` opens the Metasploit-style console."""
    if len(sys.argv) == 1:
        from vos.console import VOSConsole

        VOSConsole().run()
    else:
        app()


if __name__ == "__main__":
    main()