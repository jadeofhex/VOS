"""Docker-based isolation for safe exploit execution."""

import logging
import os
import subprocess
import time
from pathlib import Path
from typing import Optional

from vos.tools.registry import ToolRegistry, ToolResult
from vos.tools.executor import ToolExecutor

logger = logging.getLogger(__name__)


class DockerIsolation:
    """Provides Docker-based isolation for running exploits and tests safely."""

    def __init__(self, executor: ToolExecutor, registry: ToolRegistry):
        self.executor = executor
        self.registry = registry
        self.container_name_prefix = "vos-exploit"
        self.network_name = "vos-isolated"

    def check_docker(self) -> bool:
        """Check if Docker is available and running."""
        tool = self.registry.get("docker")
        return tool is not None and tool.available

    def create_network(self) -> bool:
        """Create an isolated Docker network."""
        if not self.check_docker():
            return False

        result = self.executor.execute_shell_command(
            f"docker network inspect {self.network_name} >/dev/null 2>&1 || docker network create {self.network_name}",
            timeout=30,
        )
        return result.success

    def run_isolated(
        self,
        image: str,
        command: str,
        volumes: Optional[dict[str, str]] = None,
        environment: Optional[dict[str, str]] = None,
        timeout: int = 300,
        memory_limit: str = "512m",
        cpu_limit: str = "1.0",
        no_network: bool = True,
    ) -> ToolResult:
        """Run a command in an isolated Docker container."""
        if not self.check_docker():
            return ToolResult(
                tool_name="docker_isolated",
                success=False,
                output="",
                error="Docker not available",
            )

        container_id = f"{self.container_name_prefix}-{int(time.time())}"

        # Build docker run command
        cmd_parts = [
            "docker run",
            "--rm",
            f"--name={container_id}",
            f"--memory={memory_limit}",
            f"--cpus={cpu_limit}",
        ]

        # Network isolation
        if no_network:
            cmd_parts.append("--network=none")
        else:
            cmd_parts.append(f"--network={self.network_name}")

        # Volume mounts
        if volumes:
            for host_path, container_path in volumes.items():
                cmd_parts.append(f"-v {host_path}:{container_path}:ro")

        # Environment variables
        if environment:
            for key, value in environment.items():
                cmd_parts.append(f"-e {key}={value}")

        # Image and command
        cmd_parts.append(image)
        cmd_parts.append(f'bash -c "{command}"')

        full_cmd = " ".join(cmd_parts)

        logger.info(f"[DOCKER] Running isolated: {image}")
        result = self.executor.execute_shell_command(full_cmd, timeout=timeout)

        # Cleanup
        self.executor.execute_shell_command(
            f"docker kill {container_id} 2>/dev/null; docker rm {container_id} 2>/dev/null",
            timeout=10,
        )

        return result

    def run_python_exploit(
        self,
        script: str,
        target_dir: Optional[Path] = None,
        timeout: int = 60,
    ) -> ToolResult:
        """Run a Python exploit script in an isolated container."""
        # Write script to temp file
        script_path = Path("/tmp") / f"vos_exploit_{int(time.time())}.py"
        script_path.write_text(script)

        volumes = {}
        if target_dir:
            volumes[str(target_dir)] = "/target"

        result = self.run_isolated(
            image="python:3.11-slim",
            command=f"pip install requests httpx 2>/dev/null; python /tmp/{script_path.name}",
            volumes=volumes,
            timeout=timeout,
        )

        # Cleanup script
        script_path.unlink(missing_ok=True)

        return result

    def run_node_exploit(
        self,
        script: str,
        target_dir: Optional[Path] = None,
        timeout: int = 60,
    ) -> ToolResult:
        """Run a Node.js exploit script in an isolated container."""
        script_path = Path("/tmp") / f"vos_exploit_{int(time.time())}.js"
        script_path.write_text(script)

        volumes = {}
        if target_dir:
            volumes[str(target_dir)] = "/target"

        result = self.run_isolated(
            image="node:20-slim",
            command=f"node /tmp/{script_path.name}",
            volumes=volumes,
            timeout=timeout,
        )

        script_path.unlink(missing_ok=True)
        return result

    def run_with_target_app(
        self,
        repo_path: Path,
        exploit_script: str,
        language: str = "python",
        timeout: int = 120,
    ) -> ToolResult:
        """Run an exploit against a target application in Docker.

        This starts the target app in one container and the exploit in another,
        connected via an isolated network.
        """
        if not self.check_docker():
            return ToolResult(
                tool_name="docker_target",
                success=False,
                output="",
                error="Docker not available for target isolation",
            )

        self.create_network()

        # Determine the target image based on language
        if language == "python":
            target_image = "python:3.11-slim"
            start_cmd = f"cd /target && pip install -r requirements.txt 2>/dev/null; python main.py &"
        elif language == "nodejs":
            target_image = "node:20-slim"
            start_cmd = f"cd /target && npm install 2>/dev/null; node index.js &"
        else:
            target_image = "ubuntu:22.04"
            start_cmd = f"cd /target && bash"

        # For now, run exploit directly with target mounted
        # Full multi-container setup would require docker-compose
        return self.run_isolated(
            image=target_image,
            command=f"cd /target && {exploit_script}",
            volumes={str(repo_path): "/target"},
            timeout=timeout,
            no_network=False,
        )

    def cleanup(self):
        """Clean up all VOS Docker resources."""
        # Remove all VOS containers
        self.executor.execute_shell_command(
            f"docker ps -aq --filter 'name={self.container_name_prefix}' | xargs -r docker rm -f",
            timeout=30,
        )

        # Remove VOS network
        self.executor.execute_shell_command(
            f"docker network rm {self.network_name} 2>/dev/null",
            timeout=10,
        )