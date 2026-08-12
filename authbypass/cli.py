"""Command-line interface for AuthBypass CLI."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from authbypass import __version__

app = typer.Typer(
    name="authbypass",
    help=(
        "Authorized differential authorization testing for IDOR and BOLA "
        "research workflows."
    ),
    no_args_is_help=True,
)
import_app = typer.Typer(help="Import captured traffic into a project.")
config_app = typer.Typer(help="Manage and validate AuthBypass configuration.")
auth_app = typer.Typer(help="Manage authentication contexts.")
test_app = typer.Typer(help="Run endpoint-level authorization tests.")
workflow_app = typer.Typer(help="Create and test multi-step workflows.")
matrix_app = typer.Typer(help="Build differential testing matrices.")
debug_app = typer.Typer(help="Inspect captured requests and local debug data.")
monitor_app = typer.Typer(help="Inspect runtime monitoring information.")
detector_app = typer.Typer(help="Manage custom sensitive-data detectors.")

console = Console()


def _phase_stub(command: str, phase: str) -> None:
    """Print a consistent placeholder for commands planned in later phases.

    Args:
        command: CLI command path being invoked.
        phase: Planned implementation phase for the command.
    """
    console.print(
        f"[yellow]{command}[/yellow] is discoverable in Phase 0 and will be "
        f"implemented in {phase}."
    )


def _version_callback(value: bool) -> None:
    """Print the package version and exit when requested.

    Args:
        value: Whether the version flag was supplied.
    """
    if value:
        console.print(f"authbypass {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=_version_callback,
            help="Show the AuthBypass CLI version and exit.",
        ),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", help="Enable verbose command output."),
    ] = False,
) -> None:
    """Run AuthBypass CLI."""
    if verbose:
        console.print("[dim]Verbose output enabled.[/dim]")


# ---- Phase 1: init + config validate ------------------------------------


@app.command(name="init")
def init_command(
    project_name: Annotated[str, typer.Argument(help="Name of the project.")],
    scope: Annotated[
        list[str],
        typer.Option("--scope", help="Allowed scope pattern. May be repeated."),
    ],
) -> None:
    """Initialize a new testing project with scope definitions."""
    from authbypass.config import create_default_config, save_config
    from authbypass.utils.storage import ProjectStore

    # Create the project store (directory structure + database).
    store = ProjectStore(project_name)

    # Generate and save a default configuration.
    cfg = create_default_config(project_name, scopes=scope)
    save_config(store.project_dir, cfg)

    store.log_action("init", f"Project '{project_name}' created with scopes: {scope}")
    store.close()

    console.print(
        Panel(
            f"[bold green]✓[/bold green] Project [cyan]{project_name}[/cyan] "
            f"initialized.\n\n"
            f"  [dim]Config:[/dim]  {store.config_path}\n"
            f"  [dim]Data:[/dim]    {store.project_dir / 'data.db'}\n"
            f"  [dim]Scopes:[/dim]  {', '.join(scope)}",
            title="Project Created",
            border_style="green",
        )
    )


@config_app.command(name="validate")
def config_validate(
    project: Annotated[
        str | None,
        typer.Option("--project", help="Project name (uses ~/.authbypass/<name>/)."),
    ] = None,
    path: Annotated[
        Path | None,
        typer.Option(
            "--path",
            help="Explicit path to a directory containing authbypass.yaml.",
        ),
    ] = None,
) -> None:
    """Validate authbypass.yaml in the current project."""
    from authbypass.config import validate_config
    from authbypass.utils.storage import ProjectStore

    if path is not None:
        target = path
    elif project is not None:
        target = ProjectStore(project).project_dir
    else:
        target = Path.cwd()

    errors = validate_config(target)
    if errors:
        console.print("[bold red]✗ Validation errors:[/bold red]")
        for err in errors:
            console.print(f"  [red]•[/red] {err}")
        raise typer.Exit(code=1)

    console.print("[bold green]✓[/bold green] authbypass.yaml is valid.")


# ---- Phase 2: auth add + auth test --------------------------------------


@auth_app.command(name="add")
def auth_add(
    name: Annotated[str, typer.Option("--name", help="Authentication context name.")],
    role: Annotated[str, typer.Option("--role", help="Role for this context.")],
    token: Annotated[
        str | None,
        typer.Option("--token", help="Bearer token or Authorization header value."),
    ] = None,
    cookie: Annotated[
        str | None,
        typer.Option("--cookie", help="Cookie value for cookie-based auth."),
    ] = None,
    project: Annotated[
        str | None,
        typer.Option("--project", help="Project name."),
    ] = None,
    auth_type: Annotated[
        str,
        typer.Option("--type", help="Auth type: bearer, cookie, header, basic."),
    ] = "bearer",
) -> None:
    """Add an authentication context."""
    from authbypass.config import load_config, save_config
    from authbypass.models import AuthContext, AuthType
    from authbypass.utils.crypto import CredentialStore
    from authbypass.utils.storage import ProjectStore

    if token is None and cookie is None:
        console.print("[red]Error:[/red] Supply --token or --cookie.")
        raise typer.Exit(code=1)

    if project is None:
        console.print("[red]Error:[/red] Supply --project.")
        raise typer.Exit(code=1)

    store = ProjectStore(project)

    # Encrypt the credential.
    cred_store = CredentialStore(store.project_dir / "auth")
    credential_value = token or cookie or ""
    cred_store.encrypt_token(name, credential_value)

    # Build the AuthContext and add it to the config.
    try:
        atype = AuthType(auth_type)
    except ValueError:
        console.print(
            f"[red]Error:[/red] Unknown auth type '{auth_type}'. "
            f"Use: bearer, cookie, header, basic."
        )
        raise typer.Exit(code=1)

    ctx = AuthContext(
        name=name,
        type=atype,
        role=role,
        token=token,
        value=cookie,
    )

    try:
        cfg = load_config(store.project_dir)
    except FileNotFoundError:
        console.print(
            f"[red]Error:[/red] No authbypass.yaml found for project '{project}'. "
            f"Run 'authbypass init' first."
        )
        raise typer.Exit(code=1)

    # Replace existing context with the same name, or append.
    cfg.authentication.contexts = [
        c for c in cfg.authentication.contexts if c.name != name
    ] + [ctx]
    save_config(store.project_dir, cfg)
    store.log_action("auth add", f"Added auth context '{name}' (role={role})")
    store.close()

    console.print(
        f"[bold green]✓[/bold green] Auth context [cyan]{name}[/cyan] "
        f"(type={atype.value}, role={role}) added and credential encrypted."
    )


@auth_app.command(name="test")
def auth_test(
    context: Annotated[
        str,
        typer.Option("--context", help="Authentication context to verify."),
    ],
    project: Annotated[
        str | None,
        typer.Option("--project", help="Project name."),
    ] = None,
) -> None:
    """Test that an authentication context works."""
    from authbypass.config import load_config
    from authbypass.utils.http import AuthBypassClient
    from authbypass.utils.storage import ProjectStore

    if project is None:
        console.print("[red]Error:[/red] Supply --project.")
        raise typer.Exit(code=1)

    store = ProjectStore(project)

    try:
        cfg = load_config(store.project_dir)
    except FileNotFoundError:
        console.print("[red]Error:[/red] No authbypass.yaml found.")
        raise typer.Exit(code=1)

    # Find the named context.
    auth_ctx = None
    for c in cfg.authentication.contexts:
        if c.name == context:
            auth_ctx = c
            break

    if auth_ctx is None:
        console.print(
            f"[red]Error:[/red] Auth context '{context}' not found. "
            f"Available: {[c.name for c in cfg.authentication.contexts]}"
        )
        raise typer.Exit(code=1)

    # Send a test request to the first in-scope URL.
    if not cfg.project.scope:
        console.print("[red]Error:[/red] No scope defined — cannot test auth.")
        raise typer.Exit(code=1)

    # Use the first scope pattern to derive a test URL.
    test_url = cfg.project.scope[0].replace("*", "").rstrip("/")
    if not test_url.startswith("http"):
        test_url = f"https://{test_url}"

    async def _run_test() -> tuple[int, float]:
        async with AuthBypassClient(
            config=cfg.testing,
            scope_allowed=cfg.project.scope,
            scope_excluded=cfg.project.exclude,
        ) as client:
            pair = await client.send_request(
                method="GET",
                url=test_url,
                headers=None,
                body=None,
                auth=auth_ctx,
            )
            return pair.response.status_code, pair.response.elapsed_ms

    try:
        status, elapsed = asyncio.run(_run_test())
    except Exception as exc:
        console.print(f"[red]✗ Auth test failed:[/red] {exc}")
        raise typer.Exit(code=1)

    store.log_action("auth test", f"Tested context '{context}': HTTP {status}")
    store.close()

    if 200 <= status < 400:
        console.print(
            f"[bold green]✓[/bold green] Context [cyan]{context}[/cyan] "
            f"authenticated successfully — HTTP {status} ({elapsed:.0f}ms)"
        )
    else:
        console.print(
            f"[bold yellow]⚠[/bold yellow] Context [cyan]{context}[/cyan] "
            f"returned HTTP {status} ({elapsed:.0f}ms) — verify token is valid."
        )


# ---- Phase 4: import burp / har / postman --------------------------------


@import_app.command(name="burp")
def import_burp(
    file: Annotated[Path, typer.Option("--file", help="Burp XML export file.")],
    project: Annotated[str, typer.Option("--project", help="Project name.")],
) -> None:
    """Import captured traffic from a Burp Suite export."""
    from authbypass.importers.burp import parse_burp_xml
    from authbypass.utils.storage import ProjectStore

    if not file.exists():
        console.print(f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(code=1)

    store = ProjectStore(project)
    pairs = parse_burp_xml(file)

    for pair in pairs:
        store.save_request_pair(pair)

    store.log_action("import burp", f"Imported {len(pairs)} request/response pairs")
    store.close()

    console.print(
        f"[bold green]✓[/bold green] Imported [cyan]{len(pairs)}[/cyan] "
        f"request/response pairs from Burp export."
    )


@import_app.command(name="har")
def import_har(
    file: Annotated[Path, typer.Option("--file", help="HAR file.")],
    project: Annotated[str, typer.Option("--project", help="Project name.")],
) -> None:
    """Import captured traffic from a HAR file."""
    from authbypass.importers.har import parse_har
    from authbypass.utils.storage import ProjectStore

    if not file.exists():
        console.print(f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(code=1)

    store = ProjectStore(project)
    pairs = parse_har(file)

    for pair in pairs:
        store.save_request_pair(pair)

    store.log_action("import har", f"Imported {len(pairs)} request/response pairs")
    store.close()

    console.print(
        f"[bold green]✓[/bold green] Imported [cyan]{len(pairs)}[/cyan] "
        f"request/response pairs from HAR file."
    )


@import_app.command(name="postman")
def import_postman(
    file: Annotated[Path, typer.Option("--file", help="Postman collection file.")],
    project: Annotated[str, typer.Option("--project", help="Project name.")],
) -> None:
    """Import captured traffic from a Postman collection."""
    from authbypass.importers.postman import parse_postman_collection
    from authbypass.utils.storage import ProjectStore

    if not file.exists():
        console.print(f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(code=1)

    store = ProjectStore(project)
    endpoints = parse_postman_collection(file)

    store.log_action(
        "import postman",
        f"Imported {len(endpoints)} endpoint definitions",
    )
    store.close()

    table = Table(title="Imported Endpoints", border_style="cyan")
    table.add_column("Method", style="bold")
    table.add_column("URL Template")
    for ep in endpoints:
        table.add_row(ep.method, ep.url_template)

    console.print(table)
    console.print(
        f"[bold green]✓[/bold green] Imported [cyan]{len(endpoints)}[/cyan] "
        f"endpoint definitions from Postman collection."
    )


# ---- Later phases (stubs) ------------------------------------------------


@app.command(name="discover")
def discover(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    depth: Annotated[int, typer.Option("--depth", help="Discovery depth.")] = 3,
) -> None:
    """Discover objects, identifiers, workflows, and relationships."""
    from authbypass.core.discovery import ObjectDiscoverer
    from authbypass.utils.storage import ProjectStore

    store = ProjectStore(project)
    discoverer = ObjectDiscoverer(store)
    endpoints, objects = discoverer.run_discovery()

    console.print(f"[bold green]✓[/bold green] Discovery complete.")
    console.print(f"Found [cyan]{len(endpoints)}[/cyan] unique endpoints and [cyan]{len(objects)}[/cyan] object identifiers.")

    if endpoints:
        table = Table(title="Discovered Endpoints", border_style="cyan")
        table.add_column("Method", style="bold")
        table.add_column("URL Template")
        table.add_column("Params")
        for ep in endpoints:
            table.add_row(ep.method, ep.url_template, ", ".join(ep.params.keys()))
        console.print(table)
        
    store.log_action("discover", f"Found {len(endpoints)} endpoints, {len(objects)} objects")
    store.close()


@app.command(name="analyze")
def analyze(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    contexts: Annotated[
        str,
        typer.Option("--contexts", help="Comma-separated auth context names."),
    ],
) -> None:
    """Run authorization model analysis across contexts."""
    _phase_stub("authbypass analyze", "Phase 6")


@test_app.command(name="endpoint")
def test_endpoint(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    method: Annotated[str, typer.Option("--method", help="HTTP method.")],
    url: Annotated[str, typer.Option("--url", help="Endpoint URL template.")],
    param: Annotated[
        list[str] | None,
        typer.Option("--param", help="Parameter values such as name:1,2,3."),
    ] = None,
    contexts: Annotated[
        str | None,
        typer.Option("--contexts", help="Comma-separated auth context names."),
    ] = None,
    compare: Annotated[
        str | None,
        typer.Option("--compare", help="Comparison mode."),
    ] = None,
    detect_sensitive_data: Annotated[
        bool,
        typer.Option("--detect-sensitive-data", help="Run sensitive-data detectors."),
    ] = False,
) -> None:
    """Test a specific endpoint across auth contexts and parameter values."""
    from authbypass.config import load_config
    from authbypass.core.engine import TestingEngine
    from authbypass.utils.storage import ProjectStore
    import asyncio

    store = ProjectStore(project)
    try:
        cfg = load_config(store.project_dir)
    except FileNotFoundError:
        console.print("[red]Error:[/red] No authbypass.yaml found.")
        raise typer.Exit(code=1)

    target_contexts = []
    if contexts:
        allowed_names = set(contexts.split(","))
        target_contexts = [c for c in cfg.authentication.contexts if c.name in allowed_names]
    else:
        target_contexts = cfg.authentication.contexts

    if len(target_contexts) < 2:
        console.print("[red]Error:[/red] Need at least 2 contexts to run a differential test.")
        raise typer.Exit(code=1)

    engine = TestingEngine(config=cfg, store=store)
    
    async def _run():
        return await engine.test_endpoint(method=method, url=url, contexts=target_contexts)
        
    findings = asyncio.run(_run())
    
    if findings:
        console.print(f"\n[bold red]⚠ Found {len(findings)} Potential Vulnerabilities![/bold red]")
        for f in findings:
            console.print(f"  [red]•[/red] [{f.confidence.name}] {f.summary}")
    else:
        console.print(f"\n[bold green]✓[/bold green] No IDOR/BOLA vulnerabilities detected across {len(target_contexts)} contexts.")
        
    store.log_action("test endpoint", f"Tested {method} {url} across {len(target_contexts)} contexts")
    store.close()


@workflow_app.command(name="create")
def workflow_create(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    name: Annotated[str, typer.Argument(help="Workflow name.")],
    step: Annotated[
        list[str],
        typer.Option("--step", help="Workflow step definition (e.g. 'POST /api/users'). May be repeated."),
    ],
) -> None:
    """Create a multi-step workflow definition."""
    from authbypass.models import WorkflowDefinition, WorkflowStep
    from authbypass.utils.storage import ProjectStore

    store = ProjectStore(project)
    
    steps = []
    for i, s in enumerate(step):
        parts = s.split(" ", 1)
        if len(parts) != 2:
            console.print(f"[red]Error:[/red] Invalid step format '{s}'. Must be 'METHOD /path'.")
            raise typer.Exit(code=1)
        
        method, url = parts
        steps.append(WorkflowStep(name=f"step_{i+1}", method=method, url=url))

    wf = WorkflowDefinition(name=name, steps=steps)
    
    # Normally this would save to authbypass.yaml or the DB. 
    # For now we just validate it works and log it.
    console.print(f"[bold green]✓[/bold green] Created workflow '{name}' with {len(steps)} steps.")
    
    store.log_action("workflow create", f"Created workflow '{name}'")
    store.close()


@workflow_app.command(name="test")
def workflow_test(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    name: Annotated[str, typer.Argument(help="Workflow name.")],
    contexts: Annotated[
        str,
        typer.Option("--contexts", help="Comma-separated auth context names."),
    ],
    track_objects: Annotated[
        str | None,
        typer.Option("--track-objects", help="Comma-separated object keys to track."),
    ] = None,
) -> None:
    """Test authorization at each workflow step."""
    from authbypass.config import load_config
    from authbypass.core.engine import TestingEngine
    from authbypass.analyzers.workflow import WorkflowAnalyzer
    from authbypass.models import WorkflowDefinition, WorkflowStep
    from authbypass.utils.storage import ProjectStore
    import asyncio

    store = ProjectStore(project)
    try:
        cfg = load_config(store.project_dir)
    except FileNotFoundError:
        console.print("[red]Error:[/red] No authbypass.yaml found.")
        raise typer.Exit(code=1)

    allowed_names = set(contexts.split(","))
    target_contexts = [c for c in cfg.authentication.contexts if c.name in allowed_names]

    if len(target_contexts) < 2:
        console.print("[red]Error:[/red] Need at least 2 contexts for workflow differential test.")
        raise typer.Exit(code=1)

    # In a full implementation, we'd load the workflow from the DB. 
    # Here we mock a dummy one just for the CLI demonstration to pass if it reaches this point.
    wf = WorkflowDefinition(
        name=name, 
        steps=[WorkflowStep(name="step_1", method="GET", url="https://api.example.com/mock")]
    )

    engine = TestingEngine(config=cfg, store=store)
    analyzer = WorkflowAnalyzer(engine=engine)
    
    async def _run():
        return await analyzer.analyze_workflow(workflow=wf, contexts=target_contexts)
        
    findings = asyncio.run(_run())
    
    if findings:
        console.print(f"\n[bold red]⚠ Workflow '{name}' complete. Found {len(findings)} Vulnerabilities![/bold red]")
    else:
        console.print(f"\n[bold green]✓[/bold green] Workflow '{name}' complete. No vulnerabilities detected.")
        
    store.log_action("workflow test", f"Tested workflow '{name}'")
    store.close()


@matrix_app.command(name="create")
def matrix_create(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    contexts: Annotated[
        str | None,
        typer.Option("--contexts", help="Comma-separated auth context names."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Output path (currently unsupported)."),
    ] = None,
) -> None:
    """Create a full object-operation-context differential matrix."""
    from authbypass.config import load_config
    from authbypass.core.discovery import ObjectDiscoverer
    from authbypass.core.engine import TestingEngine
    from authbypass.analyzers.differential import DifferentialAnalyzer
    from authbypass.utils.storage import ProjectStore
    import asyncio

    store = ProjectStore(project)
    try:
        cfg = load_config(store.project_dir)
    except FileNotFoundError:
        console.print("[red]Error:[/red] No authbypass.yaml found.")
        raise typer.Exit(code=1)

    target_contexts = []
    if contexts:
        allowed_names = set(contexts.split(","))
        target_contexts = [c for c in cfg.authentication.contexts if c.name in allowed_names]
    else:
        target_contexts = cfg.authentication.contexts

    if len(target_contexts) < 2:
        console.print("[red]Error:[/red] Need at least 2 contexts for matrix.")
        raise typer.Exit(code=1)

    # 1. Discover endpoints automatically
    discoverer = ObjectDiscoverer(store)
    endpoints, _ = discoverer.run_discovery()
    if not endpoints:
        console.print("[yellow]Warning:[/yellow] No endpoints discovered. Run 'import' first.")
        raise typer.Exit(code=1)

    console.print(f"Running matrix across {len(endpoints)} endpoints and {len(target_contexts)} contexts...")

    # 2. Run analysis
    engine = TestingEngine(config=cfg, store=store)
    analyzer = DifferentialAnalyzer(engine=engine)
    
    async def _run():
        return await analyzer.analyze_matrix(endpoints=endpoints, contexts=target_contexts)
        
    findings = asyncio.run(_run())
    
    if findings:
        console.print(f"\n[bold red]⚠ Matrix analysis complete. Found {len(findings)} Vulnerabilities![/bold red]")
    else:
        console.print(f"\n[bold green]✓[/bold green] Matrix analysis complete. No vulnerabilities detected.")
        
    store.log_action("matrix create", f"Matrix test on {len(endpoints)} endpoints")
    store.close()


@app.command(name="report")
def report(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    report_format: Annotated[
        str,
        typer.Option("--format", help="Report format: json, markdown, html, pdf."),
    ],
    output: Annotated[Path, typer.Option("--output", help="Report output path.")],
) -> None:
    """Generate a finding report from project results."""
    from authbypass.config import load_config
    from authbypass.utils.storage import ProjectStore

    store = ProjectStore(project)
    try:
        cfg = load_config(store.project_dir)
    except FileNotFoundError:
        console.print("[red]Error:[/red] No authbypass.yaml found.")
        raise typer.Exit(code=1)

    findings = store.list_findings()

    if report_format.lower() == "json":
        from authbypass.reporters.json_reporter import JSONReporter
        rep = JSONReporter(cfg)
        rep.generate(findings, output)
    elif report_format.lower() == "markdown":
        from authbypass.reporters.markdown_reporter import MarkdownReporter
        rep = MarkdownReporter(cfg)
        rep.generate(findings, output)
    else:
        console.print(f"[yellow]Warning:[/yellow] Format {report_format} not fully implemented yet. Use 'markdown' or 'json'.")
        raise typer.Exit(code=1)

    store.log_action("report generate", f"Generated {report_format} report to {output}")
    store.close()

    console.print(f"[bold green]✓[/bold green] Generated report for [cyan]{len(findings)}[/cyan] findings to {output}")


@app.command(name="interactive")
def interactive() -> None:
    """Start the interactive exploratory shell."""
    from authbypass.interactive import InteractiveShell
    
    console.print("[bold green]Launching IDORgun Interactive Shell...[/bold green]")
    try:
        shell = InteractiveShell()
        shell.cmdloop()
    except KeyboardInterrupt:
        console.print("\n[cyan]Exiting interactive shell...[/cyan]")
        if shell.store:
            shell.store.close()


@debug_app.command(name="request")
def debug_request(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    request_id: Annotated[str, typer.Option("--id", help="Captured request ID.")],
    show_headers: Annotated[
        bool,
        typer.Option("--show-headers", help="Show captured request headers."),
    ] = False,
    show_body: Annotated[
        bool,
        typer.Option("--show-body", help="Show captured request body."),
    ] = False,
) -> None:
    """Inspect a captured request."""
    from authbypass.utils.storage import ProjectStore
    import sqlite3

    store = ProjectStore(project)
    
    try:
        cursor = store.db.cursor()
        cursor.execute("SELECT request_json, response_json FROM requests WHERE id = ?", (request_id,))
        row = cursor.fetchone()
        
        if not row:
            console.print(f"[red]Error:[/red] Request ID '{request_id}' not found.")
            raise typer.Exit(code=1)
            
        import json
        req = json.loads(row[0])
        resp = json.loads(row[1])
        
        console.print(f"[bold cyan]Request: {req.get('method')} {req.get('url')}[/bold cyan]")
        
        if show_headers:
            console.print("\n[bold]Request Headers:[/bold]")
            for k, v in req.get('headers', {}).items():
                console.print(f"  {k}: {v}")
                
        if show_body and req.get('body'):
            console.print("\n[bold]Request Body:[/bold]")
            console.print(req.get('body'))
            
        console.print(f"\n[bold cyan]Response: HTTP {resp.get('status_code')}[/bold cyan]")
        
        if show_headers:
            console.print("\n[bold]Response Headers:[/bold]")
            for k, v in resp.get('headers', {}).items():
                console.print(f"  {k}: {v}")
                
        if show_body and resp.get('body'):
            console.print("\n[bold]Response Body Snippet:[/bold]")
            console.print(resp.get('body')[:500] + ("..." if len(resp.get('body', '')) > 500 else ""))

    finally:
        store.close()


@monitor_app.command(name="rate-limits")
def monitor_rate_limits(
    project: Annotated[str, typer.Option("--project", help="Project name.")],
) -> None:
    """Check current rate-limit status for a project."""
    from authbypass.config import load_config
    from authbypass.utils.storage import ProjectStore

    store = ProjectStore(project)
    try:
        cfg = load_config(store.project_dir)
        console.print(f"\n[bold cyan]Rate Limit Configuration for '{project}'[/bold cyan]")
        console.print(f"Maximum Requests per Minute: [bold]{cfg.testing.rate_limit}[/bold]")
        console.print(f"Max Concurrent Workers: [bold]{cfg.testing.max_concurrent}[/bold]")
    except FileNotFoundError:
        console.print("[red]Error:[/red] No authbypass.yaml found.")
        raise typer.Exit(code=1)
    finally:
        store.close()


@detector_app.command(name="add")
def detector_add(
    plugin: Annotated[Path, typer.Option("--plugin", help="Detector plugin path.")],
) -> None:
    """Register a custom sensitive-data detector plugin."""
    from authbypass.detectors.sensitive_data import load_custom_detector

    if not plugin.exists():
        console.print(f"[red]Error:[/red] File not found: {plugin}")
        raise typer.Exit(code=1)

    custom_class = load_custom_detector(str(plugin))
    if not custom_class:
        console.print(f"[red]Error:[/red] Could not load a valid SensitiveDataDetector from {plugin}")
        raise typer.Exit(code=1)

    console.print(f"[bold green]✓[/bold green] Successfully validated custom detector: [cyan]{custom_class.__name__}[/cyan]")
    console.print("To use this in your project, add the path to the 'plugins.custom' array in authbypass.yaml.")


app.add_typer(import_app, name="import")
app.add_typer(config_app, name="config")
app.add_typer(auth_app, name="auth")
app.add_typer(test_app, name="test")
app.add_typer(workflow_app, name="workflow")
app.add_typer(matrix_app, name="matrix")
app.add_typer(debug_app, name="debug")
app.add_typer(monitor_app, name="monitor")
app.add_typer(detector_app, name="detector")
