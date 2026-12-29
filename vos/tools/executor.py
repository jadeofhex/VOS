"""Tool execution engine with isolation and auditing."""

import logging
import os
import subprocess
import time
from pathlib import Path
from typing import Optional

from vos.tools.registry import Tool, ToolRegistry, ToolResult

logger = logging.getLogger(__name__)


class ToolExecutor:
    """Executes tools with proper isolation, timeouts, and auditing."""

    def __init__(self, registry: ToolRegistry, workspace_dir: Optional[Path] = None):
        self.registry = registry
        self.workspace_dir = workspace_dir or Path("/tmp/vos_workspace")
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self._active_processes: list[subprocess.Popen] = []

    def execute(
        self,
        tool_name: str,
        args: list[str],
        timeout: Optional[int] = None,
        cwd: Optional[Path] = None,
        env: Optional[dict[str, str]] = None,
        input_data: Optional[str] = None,
    ) -> ToolResult:
        """Execute a tool and capture results."""
        tool = self.registry.get(tool_name)

        if not tool:
            return ToolResult(
                tool_name=tool_name,
                success=False,
                output="",
                error=f"Tool not found: {tool_name}",
            )

        if not tool.available:
            return ToolResult(
                tool_name=tool_name,
                success=False,
                output="",
                error=f"Tool not available: {tool_name}",
            )

        # Build command
        cmd = [tool.executable] + args

        # Set up environment
        exec_env = os.environ.copy()
        if env:
            exec_env.update(env)

        # Set working directory
        work_dir = cwd or self.workspace_dir

        logger.info(f"Executing {tool_name}: {' '.join(cmd[:5])}...")

        start_time = time.time()

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout or tool.timeout,
                cwd=str(work_dir),
                env=exec_env,
                input=input_data,
            )

            duration = time.time() - start_time

            tool_result = ToolResult(
                tool_name=tool_name,
                success=result.returncode == 0,
                output=result.stdout,
                error=result.stderr,
                exit_code=result.returncode,
                duration_seconds=duration,
            )

            self.registry.record_execution(tool_result)

            logger.info(
                f"{tool_name} completed: exit={result.returncode}, "
                f"duration={duration:.2f}s, output={len(result.stdout)} chars"
            )

            return tool_result

        except subprocess.TimeoutExpired:
            duration = time.time() - start_time
            tool_result = ToolResult(
                tool_name=tool_name,
                success=False,
                output="",
                error=f"Timeout after {timeout or tool.timeout}s",
                exit_code=-1,
                duration_seconds=duration,
            )
            self.registry.record_execution(tool_result)
            return tool_result

        except Exception as e:
            duration = time.time() - start_time
            tool_result = ToolResult(
                tool_name=tool_name,
                success=False,
                output="",
                error=str(e),
                exit_code=-1,
                duration_seconds=duration,
            )
            self.registry.record_execution(tool_result)
            return tool_result

    def execute_python_script(
        self,
        script: str,
        timeout: int = 60,
        cwd: Optional[Path] = None,
    ) -> ToolResult:
        """Execute a Python script."""
        script_path = self.workspace_dir / f"script_{int(time.time())}.py"
        script_path.write_text(script)

        return self.execute(
            "python3",
            [str(script_path)],
            timeout=timeout,
            cwd=cwd,
        )

    def execute_shell_command(
        self,
        command: str,
        timeout: int = 60,
        cwd: Optional[Path] = None,
    ) -> ToolResult:
        """Execute a shell command."""
        return self.execute(
            "bash",
            ["-c", command],
            timeout=timeout,
            cwd=cwd,
        )

    def create_workspace(self, investigation_id: str) -> Path:
        """Create an isolated workspace for an investigation."""
        ws = self.workspace_dir / investigation_id
        ws.mkdir(parents=True, exist_ok=True)
        return ws

    def cleanup_workspace(self, investigation_id: str):
        """Clean up an investigation workspace."""
        import shutil
        ws = self.workspace_dir / investigation_id
        if ws.exists():
            shutil.rmtree(ws)