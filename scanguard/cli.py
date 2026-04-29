"""Typer CLI entrypoint for ScanGuard."""

from __future__ import annotations

import os
import platform
import json
import shutil
import sys
from contextlib import contextmanager
from importlib import metadata
from pathlib import Path
from typing import Callable

import click
import httpx
import typer
from dotenv import load_dotenv
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from scanguard.ai import (
    build_report_summary_with_ai,
    enrich_finding_offline,
    enrich_finding_with_ai,
    get_provider,
)
from scanguard.ai.prompt_manager import PromptManager
from scanguard.ai.safety import build_safe_prompt, wrap_untrusted_scan_evidence
from scanguard.analysis import (
    apply_mappings,
    apply_severity_rules,
    assign_confidence,
    deduplicate_findings,
)
from scanguard.config import ConfigManager
from scanguard.constants import (
    APP_NAME,
    DEFAULT_GROQ_MODEL,
    DEFAULT_OLLAMA_URL,
    DEFAULT_PROVIDER,
    DOCTOR_OLLAMA_TIMEOUT_SECONDS,
    RECON_TOOL_NAMES,
    SUPPORTED_REPORT_FORMATS,
    VERSION,
)
from scanguard.db import Database
from scanguard.exceptions import AIProviderError, ConfigError, ScanGuardError
from scanguard.logging_config import configure_logging
from scanguard.models import Finding, ImportedFile, ProjectConfig, utc_now
from scanguard.parsers import HeadersParser, NiktoParser, NmapParser, NucleiParser, WhatWebParser
from scanguard.recon import (
    ToolRun,
    create_recon_dir,
    normalize_recon_target,
    run_investigation_tools,
    run_recon_tools,
)
from scanguard.reporting import build_report_payload, render_json_report, render_markdown_report
from scanguard.storage.repository import Repository
from scanguard.ui import render_banner
from scanguard.utils.audit import append_audit_log, build_audit_event
from scanguard.utils.hashing import file_sha256, stable_identifier
from scanguard.utils.paths import (
    audit_log_path,
    create_project_structure,
    database_path,
    ensure_project_layout,
    ensure_safe_project_path,
    evidence_dir,
    find_project_root,
    resolve_report_output,
    sanitize_filename,
)
from scanguard.utils.platform import is_kali_linux
from scanguard.utils.validation import ensure_file_exists

console = Console()
app = typer.Typer(help="ScanGuard defensive vulnerability reporting CLI.", no_args_is_help=True)
import_app = typer.Typer(help="Import scanner output files.", no_args_is_help=True)
config_app = typer.Typer(help="Show or modify project configuration.", no_args_is_help=True)
prompt_app = typer.Typer(help="Show or modify report prompts.", no_args_is_help=True)
app.add_typer(import_app, name="import")
app.add_typer(config_app, name="config")
app.add_typer(prompt_app, name="prompt")


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"{APP_NAME} {VERSION}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    debug: bool = typer.Option(False, "--debug", help="Show full tracebacks for troubleshooting."),
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the installed ScanGuard version and exit.",
    ),
) -> None:
    """Configure process-wide CLI state."""

    del version
    ctx.obj = {"debug": debug}
    configure_logging(debug)
    load_dotenv()
    render_banner(console)


@contextmanager
def cli_error_boundary() -> None:
    """Render clean CLI errors unless debug mode is enabled."""

    debug = bool(click.get_current_context().obj.get("debug", False))
    try:
        yield
    except ScanGuardError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except Exception as exc:  # pragma: no cover - debug path is not primary test surface.
        if debug:
            raise
        console.print(f"[bold red]Unexpected error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc


class ProjectRuntime:
    """Convenience wrapper for project-scoped services."""

    def __init__(self, project_root: Path, repository: Repository, config_manager: ConfigManager) -> None:
        self.project_root = project_root
        self.repository = repository
        self.config_manager = config_manager
        self.prompt_manager = PromptManager(project_root)
        self.prompt_manager.ensure_optional_prompts()


def load_project_runtime() -> ProjectRuntime:
    """Locate the current project and return runtime helpers."""

    project_root = find_project_root()
    ensure_project_layout(project_root)
    repository = Repository(Database(database_path(project_root)))
    repository.initialize()
    config_manager = ConfigManager(project_root, repository)
    return ProjectRuntime(project_root, repository, config_manager)


def record_event(runtime: ProjectRuntime, action: str, details: dict[str, object]) -> None:
    """Write an audit event to both file and SQLite."""

    event = build_audit_event(action, details)
    runtime.repository.add_audit_event(event)
    append_audit_log(audit_log_path(runtime.project_root), event)


def _copy_evidence(runtime: ProjectRuntime, source_path: Path, parser_type: str) -> Path:
    digest = file_sha256(source_path)
    safe_name = sanitize_filename(source_path.name)
    destination = ensure_safe_project_path(
        runtime.project_root,
        evidence_dir(runtime.project_root) / f"{parser_type}_{digest[:12]}_{safe_name}",
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.exists():
        shutil.copy2(source_path, destination)
    return destination


def _import_with_parser(parser_factory: Callable[[], object], parser_type: str, file_path: Path) -> int:
    runtime = load_project_runtime()
    source_path = ensure_file_exists(file_path)
    stored_evidence_path = _copy_evidence(runtime, source_path, parser_type)
    parser = parser_factory()
    findings = parser.parse(stored_evidence_path)
    runtime.repository.add_imported_findings(findings)
    imported_file = ImportedFile(
        id=stable_identifier(parser_type, file_sha256(source_path), str(stored_evidence_path)),
        path=str(stored_evidence_path),
        parser_type=parser_type,
        sha256=file_sha256(source_path),
        finding_count=len(findings),
    )
    runtime.repository.record_imported_file(imported_file)
    record_event(
        runtime,
        "file_import",
        {
            "parser_type": parser_type,
            "source_path": str(source_path),
            "stored_path": str(stored_evidence_path),
            "finding_count": len(findings),
        },
    )
    return len(findings)


def _analyze_findings(runtime: ProjectRuntime, config: ProjectConfig) -> list[Finding]:
    raw_findings = runtime.repository.list_findings("imported")
    if not raw_findings:
        raise ConfigError("No imported findings are available. Import evidence files first.")

    normalized = [apply_mappings(assign_confidence(apply_severity_rules(item))) for item in raw_findings]
    deduped = deduplicate_findings(normalized)
    refined = [apply_mappings(assign_confidence(apply_severity_rules(item))) for item in deduped]

    provider = get_provider(config, runtime.prompt_manager)
    enriched: list[Finding] = []
    for finding in refined:
        baseline = enrich_finding_offline(finding)
        if provider is None:
            enriched.append(baseline)
            continue
        try:
            enriched.append(enrich_finding_with_ai(provider, runtime.prompt_manager, baseline))
        except AIProviderError:
            enriched.append(baseline)

    runtime.repository.replace_findings(enriched, "analyzed")
    record_event(
        runtime,
        "analysis_run",
        {
            "imported_count": len(raw_findings),
            "analyzed_count": len(enriched),
            "provider": config.provider,
            "model": config.model,
        },
    )
    return enriched


def _resolve_output_file(project_root: Path, report_format: str, out: str | None) -> Path:
    target = resolve_report_output(project_root, out)
    if target.is_dir() or not target.suffix:
        filename = "report.md" if report_format == "markdown" else "findings.json"
        target = target / filename
    ensure_safe_project_path(project_root, target)
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def _print_tool_runs(title: str, runs: list[ToolRun]) -> None:
    table = Table(title=title)
    table.add_column("Tool", style="red")
    table.add_column("Status", style="white")
    table.add_column("Output", style="white")
    table.add_column("Note", style="white")
    for run in runs:
        table.add_row(
            run.name,
            run.status,
            str(run.output_path) if run.output_path else "(none)",
            run.note or "",
        )
    console.print(table)


def _import_recon_outputs(run_dir: Path) -> int:
    imports: list[tuple[Callable[[], object], str, Path]] = [
        (NmapParser, "nmap", run_dir / "nmap.xml"),
        (WhatWebParser, "whatweb", run_dir / "whatweb.json"),
        (NiktoParser, "nikto", run_dir / "nikto.txt"),
        (NucleiParser, "nuclei", run_dir / "nuclei.jsonl"),
        (NucleiParser, "nuclei", run_dir / "nuclei_investigation.jsonl"),
        (HeadersParser, "headers", run_dir / "headers.txt"),
    ]
    imported = 0
    for parser_factory, parser_type, path in imports:
        if not path.exists() or path.stat().st_size == 0:
            continue
        try:
            imported += _import_with_parser(parser_factory, parser_type, path)
        except Exception as exc:
            console.print(f"[yellow]Skipped importing {path.name}: {exc}[/yellow]")
    return imported


def _write_recon_reports(
    runtime: ProjectRuntime,
    config: ProjectConfig,
    findings: list[Finding],
    output_dir: Path,
    prefix: str = "recon",
) -> tuple[Path, Path]:
    imported_files = runtime.repository.list_imported_files()
    payload = build_report_payload(config.project_name, findings, imported_files)
    markdown_path = ensure_safe_project_path(runtime.project_root, output_dir / f"{prefix}_report.md")
    json_path = ensure_safe_project_path(runtime.project_root, output_dir / f"{prefix}_findings.json")
    markdown_path.write_text(render_markdown_report(payload), encoding="utf-8")
    json_path.write_text(render_json_report(payload), encoding="utf-8")
    return markdown_path, json_path


def _terminal_ai_prompt(runtime: ProjectRuntime, user_message: str) -> str:
    findings = runtime.repository.list_findings("analyzed") or runtime.repository.list_findings("imported")
    context = {
        "project": runtime.project_root.name,
        "findings": [
            {
                "title": finding.title,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "asset": finding.affected_asset,
                "endpoint": finding.affected_endpoint,
            }
            for finding in findings[:25]
        ],
    }
    return build_safe_prompt(
        editable_prompt=runtime.prompt_manager.load_report_prompt(),
        task_prompt=(
            "Answer the user's terminal request as a defensive Kali Linux security assistant. "
            "Use the project context when relevant. You may suggest safe commands for authorized "
            "testing, but do not provide exploit payloads, credential attacks, destructive actions, "
            "persistence, reverse shells, or instructions for unauthorized access.\n\n"
            f"User request: {user_message}"
        ),
        evidence_blocks=[wrap_untrusted_scan_evidence(json.dumps(context, indent=2))],
    )


def _ask_ai(runtime: ProjectRuntime, config: ProjectConfig, message: str) -> str:
    provider = get_provider(config, runtime.prompt_manager)
    if provider is None:
        raise ConfigError(
            "AI provider is unavailable. For Groq Llama 3.3, set GROQ_API_KEY and run "
            "`scanguard config set provider groq` plus "
            f"`scanguard config set model {DEFAULT_GROQ_MODEL}`."
        )
    return provider.generate_text(_terminal_ai_prompt(runtime, message))


@app.command()
def init(project_name: str) -> None:
    """Initialize a ScanGuard project directory."""

    with cli_error_boundary():
        try:
            project_root = create_project_structure(Path.cwd(), project_name)
        except FileExistsError as exc:
            raise ConfigError(f"Project directory already exists: {project_name}") from exc
        repository = Repository(Database(database_path(project_root)))
        repository.initialize()
        config_manager = ConfigManager(project_root, repository)
        config = config_manager.create_default(project_root.name)
        prompt_manager = PromptManager(project_root)
        prompt_manager.initialize()
        runtime = ProjectRuntime(project_root, repository, config_manager)
        record_event(
            runtime,
            "project_init",
            {"project_name": config.project_name, "project_root": str(project_root)},
        )
        console.print(f"[green]Initialized ScanGuard project:[/green] {project_root}")


@app.command()
def status() -> None:
    """Show project status."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        config = runtime.config_manager.load()
        analyzed_count = runtime.repository.count_findings("analyzed")
        finding_count = analyzed_count or runtime.repository.count_findings("imported")
        imported_count = len(runtime.repository.list_imported_files())

        table = Table(title="ScanGuard Project Status")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("Project name", config.project_name)
        table.add_row("Findings", str(finding_count))
        table.add_row("Imported files", str(imported_count))
        table.add_row("AI provider", config.provider)
        table.add_row("Model", config.model or "(not set)")
        table.add_row("Report style", runtime.prompt_manager.describe_style())
        table.add_row("Database location", str(database_path(runtime.project_root)))
        console.print(table)


@app.command()
def tools() -> None:
    """Show Kali tools used by ScanGuard recon."""

    with cli_error_boundary():
        table = Table(title="ScanGuard Kali Toolchain")
        table.add_column("Tool", style="red")
        table.add_column("Status", style="white")
        table.add_column("Role", style="white")
        roles = {
            "nmap": "Service and version enumeration",
            "whatweb": "Web technology fingerprinting",
            "nikto": "Web server hardening checks",
            "nuclei": "Template-based defensive checks",
            "curl": "HTTP response header capture",
            "gobuster": "Optional path enumeration",
            "feroxbuster": "Optional path enumeration fallback",
        }
        for name in RECON_TOOL_NAMES:
            table.add_row(name, "found" if shutil.which(name) else "missing", roles[name])
        console.print(table)


@app.command()
def recon(
    target: str = typer.Argument(..., help="Authorized host, IP address, or http(s) URL."),
    scheme: str = typer.Option("https", "--scheme", help="Default scheme when target is a bare host."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirm authorized testing without prompting."),
    no_investigate: bool = typer.Option(
        False,
        "--no-investigate",
        help="Skip the post-recon investigation prompt.",
    ),
) -> None:
    """Run Kali recon tools sequentially, import outputs, and write reports."""

    with cli_error_boundary():
        if scheme not in {"http", "https"}:
            raise ConfigError("Scheme must be http or https.")
        normalized_target = normalize_recon_target(target, scheme)
        if not yes and not typer.confirm(
            "Run recon only on systems you are authorized to assess. Continue?",
            default=False,
        ):
            console.print("[yellow]Recon cancelled.[/yellow]")
            return

        runtime = load_project_runtime()
        config = runtime.config_manager.load()
        run_dir = create_recon_dir(runtime.project_root)

        console.print(f"[bold red]Starting recon:[/bold red] {normalized_target.raw}")
        console.print(f"[red]Output directory:[/red] {run_dir}")
        runs = run_recon_tools(normalized_target, run_dir)
        _print_tool_runs("Recon Results", runs)

        imported_count = _import_recon_outputs(run_dir)
        findings: list[Finding] = []
        if imported_count:
            findings = _analyze_findings(runtime, config)
            markdown_path, json_path = _write_recon_reports(runtime, config, findings, run_dir)
            console.print(f"[green]Recon report:[/green] {markdown_path}")
            console.print(f"[green]Recon JSON:[/green] {json_path}")
        else:
            console.print("[yellow]No parser-ready recon output was imported.[/yellow]")

        record_event(
            runtime,
            "recon_run",
            {
                "target": normalized_target.raw,
                "output_dir": str(run_dir),
                "imported_count": imported_count,
                "finding_count": len(findings),
            },
        )

        if no_investigate:
            return

        if typer.confirm(
            "Recon complete. Continue with safe path enumeration and further investigation?",
            default=False,
        ):
            investigation_dir = run_dir / "investigation"
            investigation_dir.mkdir()
            investigation_runs = run_investigation_tools(normalized_target, investigation_dir)
            _print_tool_runs("Further Investigation Results", investigation_runs)
            investigation_imported = _import_recon_outputs(investigation_dir)
            if investigation_imported:
                findings = _analyze_findings(runtime, config)
                markdown_path, json_path = _write_recon_reports(
                    runtime,
                    config,
                    findings,
                    investigation_dir,
                    prefix="investigation",
                )
                console.print(f"[green]Investigation report:[/green] {markdown_path}")
                console.print(f"[green]Investigation JSON:[/green] {json_path}")
            record_event(
                runtime,
                "investigation_run",
                {
                    "target": normalized_target.raw,
                    "output_dir": str(investigation_dir),
                    "imported_count": investigation_imported,
                },
            )


@app.command()
def chat(message: str | None = typer.Argument(None, help="Optional one-shot AI request.")) -> None:
    """Talk directly to the configured AI provider inside the terminal."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        config = runtime.config_manager.load()

        if message:
            console.print(_ask_ai(runtime, config, message))
            return

        console.print("[bold red]Red Skull AI chat[/bold red] Type 'exit' or 'quit' to leave.")
        while True:
            try:
                user_message = Prompt.ask("[bold red]red-skull[/bold red]")
            except (EOFError, KeyboardInterrupt):
                console.print()
                return
            if user_message.strip().lower() in {"exit", "quit"}:
                return
            console.print(_ask_ai(runtime, config, user_message))


@import_app.command("nmap")
def import_nmap(file: Path) -> None:
    """Import Nmap XML output."""

    with cli_error_boundary():
        count = _import_with_parser(NmapParser, "nmap", file)
        console.print(f"[green]Imported {count} findings from Nmap.[/green]")


@import_app.command("nuclei")
def import_nuclei(file: Path) -> None:
    """Import Nuclei JSONL output."""

    with cli_error_boundary():
        count = _import_with_parser(NucleiParser, "nuclei", file)
        console.print(f"[green]Imported {count} findings from Nuclei.[/green]")


@import_app.command("nikto")
def import_nikto(file: Path) -> None:
    """Import Nikto text output."""

    with cli_error_boundary():
        count = _import_with_parser(NiktoParser, "nikto", file)
        console.print(f"[green]Imported {count} findings from Nikto.[/green]")


@import_app.command("headers")
def import_headers(file: Path) -> None:
    """Import raw HTTP headers text."""

    with cli_error_boundary():
        count = _import_with_parser(HeadersParser, "headers", file)
        console.print(f"[green]Imported {count} findings from HTTP headers.[/green]")


@import_app.command("whatweb")
def import_whatweb(file: Path) -> None:
    """Import WhatWeb JSON or text output."""

    with cli_error_boundary():
        count = _import_with_parser(WhatWebParser, "whatweb", file)
        console.print(f"[green]Imported {count} findings from WhatWeb.[/green]")


@app.command()
def analyze() -> None:
    """Analyze, deduplicate, and enrich imported findings."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        config = runtime.config_manager.load()
        findings = _analyze_findings(runtime, config)
        console.print(f"[green]Analyzed {len(findings)} findings.[/green]")


@app.command()
def report(
    format: str = typer.Option(..., "--format", help="Report format: markdown or json."),
    out: str | None = typer.Option(None, "--out", help="Safe output path inside the project."),
) -> None:
    """Generate Markdown or JSON reports."""

    with cli_error_boundary():
        report_format = format.lower().strip()
        if report_format not in SUPPORTED_REPORT_FORMATS:
            raise ConfigError(f"Unsupported report format: {report_format}")

        runtime = load_project_runtime()
        config = runtime.config_manager.load()
        findings = runtime.repository.list_findings("analyzed") or runtime.repository.list_findings("imported")
        if not findings:
            raise ConfigError("No findings are available to report.")

        imported_files = runtime.repository.list_imported_files()
        payload = build_report_payload(config.project_name, findings, imported_files)
        provider = get_provider(config, runtime.prompt_manager)
        if provider is not None:
            try:
                ai_summary = build_report_summary_with_ai(provider, runtime.prompt_manager, findings)
                payload = payload.model_copy(
                    update={
                        "executive_summary": ai_summary.get("executive_summary", payload.executive_summary),
                        "prioritized_fix_roadmap_summary": ai_summary.get(
                            "prioritized_fix_roadmap_summary",
                            payload.prioritized_fix_roadmap_summary,
                        ),
                    }
                )
            except AIProviderError:
                pass

        output_path = _resolve_output_file(runtime.project_root, report_format, out)
        rendered = (
            render_markdown_report(payload)
            if report_format == "markdown"
            else render_json_report(payload)
        )
        output_path.write_text(rendered, encoding="utf-8")
        record_event(
            runtime,
            "report_generation",
            {"format": report_format, "output_path": str(output_path)},
        )
        console.print(f"[green]Generated {report_format} report:[/green] {output_path}")


@config_app.command("show")
def config_show() -> None:
    """Show the current project configuration."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        config = runtime.config_manager.load()
        table = Table(title="Project Configuration")
        table.add_column("Key", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("project_name", config.project_name)
        table.add_row("provider", config.provider)
        table.add_row("model", config.model or "(not set)")
        table.add_row("created_at", config.created_at.isoformat())
        table.add_row("updated_at", config.updated_at.isoformat())
        console.print(table)


@config_app.command("set")
def config_set(key: str, value: str) -> None:
    """Update a config value."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        if key == "provider" and value not in {"offline", "gemini", "ollama", "groq"}:
            raise ConfigError("Provider must be one of: offline, gemini, ollama, groq.")
        updated = runtime.config_manager.set_value(key, value)
        record_event(runtime, "config_change", {"key": key, "value": value})
        console.print(f"[green]Updated {key} to {getattr(updated, key)}.[/green]")


@prompt_app.command("show")
def prompt_show() -> None:
    """Show the editable report prompt."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        console.print("[bold]Editable report prompt[/bold]")
        console.print(runtime.prompt_manager.load_report_prompt())
        console.print("[bold]Editable Groq system prompt[/bold]")
        console.print(runtime.prompt_manager.load_groq_system_prompt())
        console.print("[bold]System safety prompt reference[/bold]")
        console.print(runtime.prompt_manager.load_system_prompt())


@prompt_app.command("edit")
def prompt_edit() -> None:
    """Edit the report prompt in a local editor."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        updated = runtime.prompt_manager.edit_report_prompt()
        if updated is None:
            console.print("[yellow]Prompt edit cancelled.[/yellow]")
            return
        record_event(runtime, "prompt_change", {"action": "edit"})
        console.print("[green]Prompt updated.[/green]")


@prompt_app.command("edit-groq-system")
def prompt_edit_groq_system() -> None:
    """Edit the Groq Llama terminal system prompt."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        updated = runtime.prompt_manager.edit_groq_system_prompt()
        if updated is None:
            console.print("[yellow]Groq system prompt edit cancelled.[/yellow]")
            return
        record_event(runtime, "prompt_change", {"action": "edit_groq_system"})
        console.print("[green]Groq system prompt updated.[/green]")


@prompt_app.command("reset")
def prompt_reset() -> None:
    """Reset the editable report prompt to the default."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        runtime.prompt_manager.reset_report_prompt()
        record_event(runtime, "prompt_change", {"action": "reset"})
        console.print("[green]Prompt reset to default.[/green]")


@prompt_app.command("reset-groq-system")
def prompt_reset_groq_system() -> None:
    """Reset the Groq Llama terminal system prompt."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        runtime.prompt_manager.reset_groq_system_prompt()
        record_event(runtime, "prompt_change", {"action": "reset_groq_system"})
        console.print("[green]Groq system prompt reset to default.[/green]")


@prompt_app.command("validate")
def prompt_validate() -> None:
    """Validate the editable prompt against safety boundaries."""

    with cli_error_boundary():
        runtime = load_project_runtime()
        runtime.prompt_manager.validate_current_prompt()
        console.print("[green]Prompt validation passed.[/green]")


@app.command()
def doctor() -> None:
    """Run a local readiness and environment check."""

    checks: list[tuple[str, str, str]] = []
    kali_ok = is_kali_linux()
    checks.append(
        (
            "Kali Linux",
            "PASS" if kali_ok else "FAIL",
            "Kali detected" if kali_ok else "ScanGuard is intended to run only on Kali Linux.",
        )
    )
    python_ok = sys.version_info >= (3, 11)
    checks.append(
        (
            "Python version",
            "PASS" if python_ok else "FAIL",
            platform.python_version(),
        )
    )

    package_names = ["scanguard", "typer", "rich", "pydantic", "httpx"]
    package_versions = []
    for package_name in package_names:
        try:
            package_versions.append(f"{package_name}={metadata.version(package_name)}")
        except metadata.PackageNotFoundError:
            package_versions.append(f"{package_name}=missing")
    checks.append(("Package versions", "PASS", ", ".join(package_versions)))

    runtime: ProjectRuntime | None = None
    config: ProjectConfig | None = None
    try:
        runtime = load_project_runtime()
        config = runtime.config_manager.load()
        checks.append(("Project folder validity", "PASS", str(runtime.project_root)))
        integrity = Database(database_path(runtime.project_root)).integrity_check()
        checks.append(("Database validity", "PASS" if integrity == "ok" else "WARN", integrity))
    except ScanGuardError as exc:
        checks.append(("Project folder validity", "WARN", str(exc)))
        checks.append(("Database validity", "WARN", "Skipped because no valid project was found."))

    provider_name = config.provider if config else DEFAULT_PROVIDER
    checks.append(("Configured provider", "PASS", provider_name))

    if provider_name == "gemini":
        gemini_key = bool(os.getenv("GEMINI_API_KEY"))
        checks.append(
            (
                "Gemini API key",
                "PASS" if gemini_key else "WARN",
                "Present" if gemini_key else "GEMINI_API_KEY is not set.",
            )
        )
    elif provider_name == "groq":
        groq_key = bool(os.getenv("GROQ_API_KEY"))
        checks.append(
            (
                "Groq API key",
                "PASS" if groq_key else "WARN",
                "Present" if groq_key else "GROQ_API_KEY is not set.",
            )
        )
    elif provider_name == "ollama":
        base_url = os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL)
        try:
            with httpx.Client(timeout=DOCTOR_OLLAMA_TIMEOUT_SECONDS) as client:
                response = client.get(f"{base_url.rstrip('/')}/api/version")
                response.raise_for_status()
            checks.append(("Ollama server", "PASS", f"Reachable at {base_url}"))
        except httpx.HTTPError as exc:
            checks.append(("Ollama server", "WARN", f"Unavailable at {base_url}: {exc}"))
    else:
        checks.append(("AI configuration", "PASS", "Offline mode is available."))

    for tool_name in RECON_TOOL_NAMES:
        checks.append(
            (
                f"Tool: {tool_name}",
                "PASS" if shutil.which(tool_name) else "WARN",
                shutil.which(tool_name) or "Not found on PATH.",
            )
        )

    table = Table(title="ScanGuard Doctor")
    table.add_column("Check", style="cyan")
    table.add_column("Status", style="white")
    table.add_column("Details", style="white")
    for check, status, details in checks:
        table.add_row(check, status, details)
    console.print(table)
