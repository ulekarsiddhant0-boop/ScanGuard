from __future__ import annotations

import subprocess
from datetime import datetime, timezone
from pathlib import Path

from vulnreport.command_runner.allowlist import AllowlistDecision, evaluate_command
from vulnreport.command_runner.audit import AuditLogger
from vulnreport.config import ProjectPaths
from vulnreport.db import Database
from vulnreport.models import ProjectConfigModel, ToolExecutionRecord


class SafeCommandRunner:
    def __init__(self, paths: ProjectPaths, config: ProjectConfigModel, database: Database) -> None:
        self.paths = paths
        self.config = config
        self.database = database
        self.audit = AuditLogger(paths.audit_log)

    def plan(self, command: str) -> AllowlistDecision:
        authorized_targets = {item.target for item in self.config.authorized_targets if item.authorized}
        return evaluate_command(
            command,
            project_root=self.paths.root,
            authorized_targets=authorized_targets,
            allow_nuclei_normal_templates=self.config.command_policy.allow_nuclei_normal_templates,
        )

    def run(
        self,
        *,
        project: str,
        command: str,
        execute: bool,
    ) -> ToolExecutionRecord:
        decision = self.plan(command)
        if not decision.allowed:
            raise ValueError(decision.reason)

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_name = "_".join(decision.argv[:2]).replace("/", "_")
        stdout_path = self.paths.command_logs_dir / f"{timestamp}_{safe_name}.stdout.log"
        stderr_path = self.paths.command_logs_dir / f"{timestamp}_{safe_name}.stderr.log"

        record = ToolExecutionRecord(
            command=decision.argv,
            cwd=str(self.paths.root),
            dry_run=not execute,
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
        )
        self.audit.log(
            "command_planned",
            {"command": decision.argv, "cwd": str(self.paths.root), "dry_run": not execute},
        )

        if not execute:
            self.database.record_tool_run(project, record)
            return record

        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        with stdout_path.open("w", encoding="utf-8") as stdout_handle, stderr_path.open(
            "w", encoding="utf-8"
        ) as stderr_handle:
            try:
                result = subprocess.run(
                    decision.argv,
                    cwd=self.paths.root,
                    shell=False,
                    stdout=stdout_handle,
                    stderr=stderr_handle,
                    text=True,
                    check=False,
                )
                record.exit_code = result.returncode
            except FileNotFoundError:
                stderr_handle.write(f"Binary not found: {decision.argv[0]}\n")
                record.exit_code = 127

        self.audit.log(
            "command_executed",
            {
                "command": decision.argv,
                "cwd": str(self.paths.root),
                "exit_code": record.exit_code,
                "stdout_path": str(stdout_path),
                "stderr_path": str(stderr_path),
            },
        )
        self.database.record_tool_run(project, record)
        return record
