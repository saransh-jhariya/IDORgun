"""Interactive Shell for AuthBypass CLI."""

from __future__ import annotations

import asyncio
import cmd
import shlex
from typing import Any

from rich.console import Console
from rich.table import Table

from authbypass.config import load_config
from authbypass.core.engine import TestingEngine
from authbypass.utils.storage import ProjectStore

console = Console()


class InteractiveShell(cmd.Cmd):
    """REPL shell for exploratory IDOR testing."""

    intro = (
        "[bold cyan]AuthBypass CLI - Interactive Shell[/bold cyan]\n"
        "Type 'help' or '?' to list commands.\n"
    )
    prompt = "idorgun>> "

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Use rich print for standard output inside the shell
        self.use_rawinput = True
        self.store: ProjectStore | None = None
        self.config = None
        self.active_context_name: str | None = None

    def _update_prompt(self) -> None:
        proj = self.store.project_name if self.store else "none"
        ctx = self.active_context_name or "none"
        self.prompt = f"idorgun ({proj} | {ctx})>> "

    def do_load(self, arg: str) -> None:
        """Load a project:  load <project_name>"""
        if not arg:
            console.print("[red]Usage: load <project_name>[/red]")
            return

        try:
            self.store = ProjectStore(arg.strip())
            self.config = load_config(self.store.project_dir)
            console.print(f"[green]Loaded project '{arg}'[/green]")
            self._update_prompt()
        except FileNotFoundError:
            console.print(f"[red]No authbypass.yaml found for project '{arg}'[/red]")
            self.store = None
            self.config = None

    def do_auth(self, arg: str) -> None:
        """Set active context:  auth use <context_name>"""
        if not self.config:
            console.print("[red]Must load a project first.[/red]")
            return

        parts = arg.split()
        if len(parts) != 2 or parts[0] != "use":
            console.print("[red]Usage: auth use <context_name>[/red]")
            return

        name = parts[1]
        valid_contexts = [c.name for c in self.config.authentication.contexts]
        if name not in valid_contexts:
            console.print(f"[red]Context '{name}' not found. Available: {', '.join(valid_contexts)}[/red]")
            return

        self.active_context_name = name
        console.print(f"[green]Switched active context to '{name}'[/green]")
        self._update_prompt()

    def do_test(self, arg: str) -> None:
        """Test an endpoint differentially:  test endpoint <METHOD> <URL> --compare-with <context>"""
        if not self.config or not self.store:
            console.print("[red]Must load a project first.[/red]")
            return
        if not self.active_context_name:
            console.print("[red]Must select an active auth context first (auth use <name>).[/red]")
            return

        args = shlex.split(arg)
        if len(args) < 3 or args[0] != "endpoint":
            console.print("[red]Usage: test endpoint <METHOD> <URL> [--compare-with <context>][/red]")
            return

        method = args[1].upper()
        url = args[2]
        
        compare_with = None
        if "--compare-with" in args:
            idx = args.index("--compare-with")
            if idx + 1 < len(args):
                compare_with = args[idx + 1]

        # Resolve contexts
        ctx_dict = {c.name: c for c in self.config.authentication.contexts}
        ctx_a = ctx_dict.get(self.active_context_name)
        
        target_contexts = [ctx_a]
        if compare_with:
            ctx_b = ctx_dict.get(compare_with)
            if not ctx_b:
                console.print(f"[red]Context '{compare_with}' not found.[/red]")
                return
            target_contexts.append(ctx_b)
        else:
            # Test against all other contexts by default
            target_contexts = list(ctx_dict.values())

        if len(target_contexts) < 2:
            console.print("[red]Need at least 2 contexts to run a differential test.[/red]")
            return

        engine = TestingEngine(self.config, self.store)
        
        async def _run() -> None:
            findings = await engine.test_endpoint(method, url, target_contexts)
            if findings:
                console.print(f"\n[bold red]⚠ Found {len(findings)} Potential Vulnerabilities![/bold red]")
                for f in findings:
                    console.print(f"  [red]•[/red] [{f.confidence.name}] {f.summary}")
            else:
                console.print(f"\n[bold green]✓[/bold green] No vulnerabilities detected across {len(target_contexts)} contexts.")
        
        asyncio.run(_run())

    def do_discover(self, arg: str) -> None:
        """Discover endpoints in loaded traffic:  discover"""
        if not self.store:
            console.print("[red]Must load a project first.[/red]")
            return

        from authbypass.core.discovery import ObjectDiscoverer
        discoverer = ObjectDiscoverer(self.store)
        endpoints, objects = discoverer.run_discovery()

        console.print(f"Found [cyan]{len(endpoints)}[/cyan] unique endpoints and [cyan]{len(objects)}[/cyan] objects.")
        if endpoints:
            table = Table(title="Recent Discovered Endpoints", border_style="cyan")
            table.add_column("Method", style="bold")
            table.add_column("URL Template")
            for ep in endpoints[:10]:  # Show top 10
                table.add_row(ep.method, ep.url_template)
            console.print(table)

    def do_exit(self, arg: str) -> bool:
        """Exit the interactive shell."""
        console.print("[cyan]Exiting interactive shell...[/cyan]")
        if self.store:
            self.store.close()
        return True

    def precmd(self, line: str) -> str:
        """Hook before command execution to support rich output for help."""
        # Convert clear to empty line to avoid cmd.Cmd trying to run 'clear'
        if line.strip() == "clear":
            console.clear()
            return ""
        return line

    def emptyline(self) -> bool:
        """Do nothing on empty line."""
        pass
