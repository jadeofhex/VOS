"""Docker-based target application manager.

Launches target applications in Docker containers, waits for them to be ready,
allows exploit testing against the live application, and cleans up.
"""

import asyncio
import json
import logging
import os
import re
import shlex
import socket
import subprocess
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from vos.tools.registry import ToolRegistry, ToolResult
from vos.tools.executor import ToolExecutor

logger = logging.getLogger(__name__)


@dataclass
class DockerTargetInfo:
    """Information about a running Docker target."""
    container_id: str
    container_name: str
    image: str
    host: str = "127.0.0.1"
    port: int = 3000
    internal_port: int = 3000
    status: str = "created"  # created, running, stopped, error
    started_at: float = 0.0
    ready_at: float = 0.0
    logs: list[str] = field(default_factory=list)
    build_commands: list[str] = field(default_factory=list)
    run_command: str = ""


# Well-known Docker images for common target applications
KNOWN_TARGET_IMAGES = {
    "juice-shop": {
        "image": "bkimminich/juice-shop:latest",
        "port": 3000,
        "internal_port": 3000,
        "health_check": "/",
        "build_from_source": False,
        "description": "OWASP Juice Shop - intentionally vulnerable web app",
    },
    "bodgeit": {
        "image": "pyemagination/bodgeit:latest",
        "port": 8080,
        "internal_port": 8080,
        "health_check": "/bodgeit/",
        "build_from_source": False,
        "description": "BodgeIt - intentionally vulnerable web app",
    },
    "dvwa": {
        "image": "vulnerables/web-dvwa:latest",
        "port": 80,
        "internal_port": 80,
        "health_check": "/login.php",
        "build_from_source": False,
        "description": "DVWA - Damn Vulnerable Web Application",
    },
    "webgoat": {
        "image": "WebGoat/webgoat-container:latest",
        "port": 8080,
        "internal_port": 8080,
        "health_check": "/webgoat/",
        "build_from_source": False,
        "description": "WebGoat - intentionally vulnerable web app",
    },
    "nodejs": {
        "image": "node:20-slim",
        "port": 3000,
        "internal_port": 3000,
        "health_check": "/",
        "build_from_source": True,
        "description": "Node.js application",
    },
    "python": {
        "image": "python:3.11-slim",
        "port": 8000,
        "internal_port": 8000,
        "health_check": "/",
        "build_from_source": True,
        "description": "Python application",
    },
    "php": {
        "image": "php:8.2-apache",
        "port": 80,
        "internal_port": 80,
        "health_check": "/",
        "build_from_source": True,
        "description": "PHP application",
    },
}


class DockerTargetManager:
    """Manages target applications running in Docker containers.
    
    Capabilities:
    - Launch target apps from known images (Juice Shop, DVWA, etc.)
    - Build and run custom apps from source in Docker
    - Wait for app readiness (health checks)
    - Execute curl/wget exploits against the running app
    - Collect logs and evidence
    - Clean up containers
    """

    def __init__(self, executor: ToolExecutor, registry: ToolRegistry):
        self.executor = executor
        self.registry = registry
        self.network_name = "vos-target-net"
        self.container_prefix = "vos-target"
        self._targets: dict[str, DockerTargetInfo] = {}
        self._docker_available = False

    def check_docker(self) -> bool:
        """Check if Docker is available."""
        if self._docker_available:
            return True
        
        tool = self.registry.get("docker")
        if tool and tool.available:
            result = self.executor.execute_shell_command("docker info >/dev/null 2>&1", timeout=15)
            self._docker_available = result.success
            return self._docker_available
        
        # Fallback: check directly
        result = self.executor.execute_shell_command("docker info >/dev/null 2>&1", timeout=15)
        self._docker_available = result.success
        return self._docker_available

    def _ensure_network(self):
        """Ensure the VOS target network exists."""
        self.executor.execute_shell_command(
            f"docker network inspect {self.network_name} >/dev/null 2>&1 || "
            f"docker network create {self.network_name}",
            timeout=30,
        )

    def _find_free_port(self, start: int = 3000, end: int = 3100) -> int:
        """Find a free port on the host."""
        for port in range(start, end):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex(("127.0.0.1", port))
                sock.close()
                if result != 0:  # Port is free
                    return port
            except Exception:
                continue
        return start  # Fallback

    async def launch_known_target(
        self,
        target_name: str,
        host_port: Optional[int] = None,
    ) -> DockerTargetInfo:
        """Launch a known target application from its Docker image.
        
        Args:
            target_name: Name of the target (e.g., 'juice-shop', 'dvwa')
            host_port: Optional specific host port (auto-detected if not set)
        
        Returns:
            DockerTargetInfo with container details
        """
        if not self.check_docker():
            raise RuntimeError("Docker is not available")

        target_config = KNOWN_TARGET_IMAGES.get(target_name)
        if not target_config:
            available = ", ".join(KNOWN_TARGET_IMAGES.keys())
            raise ValueError(f"Unknown target: {target_name}. Available: {available}")

        container_name = f"{self.container_prefix}-{target_name}-{int(time.time())}"
        internal_port = target_config["internal_port"]
        port = host_port or self._find_free_port(internal_port, internal_port + 100)

        # Ensure network exists FIRST
        self._ensure_network()

        # Pull image if not present
        pull_result = self.executor.execute_shell_command(
            f"docker pull {target_config['image']}",
            timeout=300,
        )
        if not pull_result.success:
            logger.warning(f"Failed to pull {target_config['image']}: {pull_result.error}")

        # Run container
        run_cmd = (
            f"docker run -d "
            f"--name {container_name} "
            f"--network {self.network_name} "
            f"-p {port}:{internal_port} "
            f"--memory 512m "
            f"--cpus 1.0 "
            f"{target_config['image']}"
        )

        result = self.executor.execute_shell_command(run_cmd, timeout=60)
        if not result.success:
            raise RuntimeError(f"Failed to start container: {result.error}")

        container_id = result.output.strip()

        info = DockerTargetInfo(
            container_id=container_id,
            container_name=container_name,
            image=target_config["image"],
            host="127.0.0.1",
            port=port,
            internal_port=internal_port,
            status="running",
            started_at=time.time(),
        )

        self._targets[container_name] = info
        self._ensure_network()

        # Wait for readiness
        await self._wait_for_ready(info, target_config["health_check"])

        logger.info(f"Launched {target_name} at http://{info.host}:{info.port}")
        return info

    async def launch_from_source(
        self,
        repo_path: Path,
        language: str = "nodejs",
        port: int = 3000,
        install_command: str = "",
        build_command: str = "",
        run_command: str = "",
        env_vars: Optional[dict[str, str]] = None,
    ) -> DockerTargetInfo:
        """Build and launch a target application from source in Docker.
        
        Args:
            repo_path: Path to the source repository
            language: Language/runtime (nodejs, python, php, go, java)
            port: Port to expose
            install_command: Dependency install command
            build_command: Build command
            run_command: Run/start command
            env_vars: Environment variables
        """
        if not self.check_docker():
            raise RuntimeError("Docker is not available")

        self._ensure_network()

        # Select base image
        image_map = {
            "nodejs": "node:20-slim",
            "python": "python:3.11-slim",
            "php": "php:8.2-apache",
            "go": "golang:1.21",
            "java": "eclipse-temurin:21-jdk",
            "ruby": "ruby:3.2",
        }
        base_image = image_map.get(language, "ubuntu:22.04")

        container_name = f"{self.container_prefix}-src-{int(time.time())}"
        host_port = self._find_free_port(port, port + 100)

        # Auto-detect commands if not provided
        if not install_command:
            install_command = self._detect_install_command(repo_path, language)
        if not build_command:
            build_command = self._detect_build_command(repo_path, language)
        if not run_command:
            run_command = self._detect_run_command(repo_path, language)

        # Build the startup script
        startup_script = f"""
set -e
cd /app
{install_command}
{build_command}
{run_command}
"""

        # Write startup script to temp file
        script_path = Path(f"/tmp/vos_startup_{int(time.time())}.sh")
        script_path.write_text(startup_script)
        script_path.chmod(0o755)

        # Build env flags
        env_flags = ""
        if env_vars:
            for k, v in env_vars.items():
                env_flags += f"-e {k}='{v}' "

        # Run container with source mounted
        run_cmd = (
            f"docker run -d "
            f"--name {container_name} "
            f"--network {self.network_name} "
            f"-p {host_port}:{port} "
            f"--memory 1g "
            f"--cpus 2.0 "
            f"{env_flags}"
            f"-v {repo_path}:/app "
            f"-v {script_path}:/startup.sh:ro "
            f"{base_image} "
            f"bash /startup.sh"
        )

        result = self.executor.execute_shell_command(run_cmd, timeout=60)
        if not result.success:
            script_path.unlink(missing_ok=True)
            raise RuntimeError(f"Failed to start container: {result.error}")

        container_id = result.output.strip()

        info = DockerTargetInfo(
            container_id=container_id,
            container_name=container_name,
            image=base_image,
            host="127.0.0.1",
            port=host_port,
            internal_port=port,
            status="running",
            started_at=time.time(),
            build_commands=[install_command, build_command, run_command],
            run_command=run_command,
        )

        self._targets[container_name] = info

        # Wait for readiness
        await self._wait_for_ready(info, "/")

        script_path.unlink(missing_ok=True)
        logger.info(f"Launched source app at http://{info.host}:{info.port}")
        return info

    async def _wait_for_ready(self, info: DockerTargetInfo, health_path: str, timeout: int = 120):
        """Wait for the container to be ready to accept connections."""
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            # Check if container is still running
            status_result = self.executor.execute_shell_command(
                f"docker inspect --format='{{{{.State.Status}}}}' {info.container_name}",
                timeout=10,
            )
            if status_result.output.strip() != "running":
                # Get logs for debugging
                logs = self.get_container_logs(info.container_name, lines=50)
                info.status = "error"
                info.logs = logs
                raise RuntimeError(f"Container stopped: {logs}")

            # Try to connect to the port
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((info.host, info.port))
                sock.close()
                if result == 0:
                    # Port is open, try HTTP health check
                    http_result = self.executor.execute_shell_command(
                        f"curl -s -o /dev/null -w '%{{http_code}}' "
                        f"--connect-timeout 5 "
                        f"http://{info.host}:{info.port}{health_path}",
                        timeout=15,
                    )
                    if http_result.success and http_result.output.strip() in ("200", "301", "302", "403"):
                        info.status = "ready"
                        info.ready_at = time.time()
                        return
            except Exception:
                pass

            # Also check container logs for errors
            await asyncio.sleep(2)

        # Timeout - get logs
        logs = self.get_container_logs(info.container_name, lines=50)
        info.status = "timeout"
        info.logs = logs
        raise RuntimeError(f"Container not ready after {timeout}s. Logs: {''.join(logs[-20:])}")

    def get_container_logs(self, container_name: str, lines: int = 100) -> list[str]:
        """Get container logs."""
        result = self.executor.execute_shell_command(
            f"docker logs --tail {lines} {container_name} 2>&1",
            timeout=15,
        )
        if result.success:
            return result.output.split("\n")
        return [result.error]

    def execute_curl(
        self,
        target: DockerTargetInfo,
        method: str = "GET",
        path: str = "/",
        data: Optional[str] = None,
        headers: Optional[dict[str, str]] = None,
        timeout: int = 30,
    ) -> dict:
        """Execute a curl request against the running target.
        
        Returns dict with status_code, body, headers, elapsed_ms.
        """
        url = f"http://{target.host}:{target.port}{path}"
        
        cmd_parts = [
            "curl", "-s", "-w", "'\\n---HTTP_CODE:%{http_code}---\\n'",
            "-D", "-",  # Include headers
            "--connect-timeout", str(min(timeout, 10)),
            "-m", str(timeout),
        ]

        if method.upper() != "GET":
            cmd_parts.extend(["-X", method.upper()])

        if headers:
            for k, v in headers.items():
                cmd_parts.extend(["-H", shlex.quote(f"{k}: {v}")])

        if data:
            cmd_parts.extend(["-d", shlex.quote(data)])

        cmd_parts.append(shlex.quote(url))

        cmd = " ".join(cmd_parts)
        result = self.executor.execute_shell_command(cmd, timeout=timeout + 5)

        # Parse response
        output = result.output
        status_code = 0
        body = output
        resp_headers = {}

        # Extract HTTP status code
        code_match = re.search(r'---HTTP_CODE:(\d+)---', output)
        if code_match:
            status_code = int(code_match.group(1))
            raw = output[:code_match.start()]

            # Separate response headers from the response body
            if "\r\n\r\n" in raw:
                header_section, body = raw.split("\r\n\r\n", 1)
                header_delimiter = "\r\n"
            elif "\n\n" in raw:
                header_section, body = raw.split("\n\n", 1)
                header_delimiter = "\n"
            else:
                header_section, body = "", raw
                header_delimiter = "\n"

            body = body.strip()
            for line in header_section.split(header_delimiter):
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_headers[k.strip()] = v.strip()

        return {
            "status_code": status_code,
            "body": body[:10000],
            "headers": resp_headers,
            "url": url,
            "raw": output[:15000],
            "success": result.success,
            "error": result.error,
        }

    def execute_curl_exploit(
        self,
        target: DockerTargetInfo,
        vuln_id: str,
        payload: str,
        method: str = "GET",
        path: str = "/",
        extra_headers: Optional[dict[str, str]] = None,
    ) -> dict:
        """Execute a specific exploit payload against the target.
        
        Constructs the appropriate curl command based on vulnerability type
        and returns the response for analysis.
        """
        headers = extra_headers or {}
        
        # Add content-type for POST requests with data
        if method.upper() == "POST" and payload:
            headers.setdefault("Content-Type", "application/json")

        # For GET requests, pass the payload as a query parameter (q=...) when the
        # endpoint does not already define a query string.
        effective_path = path
        if method.upper() == "GET" and payload and "?" not in path:
            effective_path = f"{path}?q={urllib.parse.quote(payload, safe='')}"

        result = self.execute_curl(
            target=target,
            method=method,
            path=effective_path,
            data=payload if method.upper() in ("POST", "PUT", "PATCH") else None,
            headers=headers,
        )

        # Analyze response for exploitation evidence
        analysis = self._analyze_exploit_response(result, vuln_id, payload)
        result["analysis"] = analysis

        return result

    def _analyze_exploit_response(self, response: dict, vuln_id: str, payload: str) -> dict:
        """Analyze an exploit response for signs of successful exploitation."""
        analysis = {
            "exploited": False,
            "evidence": [],
            "confidence": 0.0,
        }

        status = response.get("status_code", 0)
        body = response.get("body", "").lower()

        # SQL Injection indicators
        if "sql" in vuln_id or "injection" in vuln_id:
            sql_errors = [
                "sql syntax", "mysql_fetch", "ora-", "pgsql", "sqlite",
                "unclosed quotation", "microsoft ole db", "odbc sql server",
                "quoted string not properly terminated",
            ]
            for err in sql_errors:
                if err in body:
                    analysis["exploited"] = True
                    analysis["evidence"].append(f"SQL error in response: {err}")
                    analysis["confidence"] = max(analysis["confidence"], 0.8)

            # Authentication bypass via SQL injection: a login-style endpoint
            # returns a session token/JWT after an injection payload is sent.
            if status == 200 and "'" in payload and (
                '"authentication"' in body or '"token"' in body or '"access_token"' in body
            ) and ("login" in vuln_id or "auth" in vuln_id or "password" in payload or "email" in payload):
                analysis["exploited"] = True
                analysis["evidence"].append(
                    f"SQL injection authentication bypass - HTTP {status} returned an authentication token"
                )
                analysis["confidence"] = max(analysis["confidence"], 0.95)

            # Check for data exfiltration
            if status == 200 and len(body) > 100:
                analysis["evidence"].append(f"Large response body ({len(body)} chars) - possible data exfiltration")
                analysis["confidence"] = max(analysis["confidence"], 0.5)

        # Command injection indicators
        if "command" in vuln_id or "rce" in vuln_id or "exec" in vuln_id:
            cmd_outputs = ["uid=", "gid=", "root:", "daemon:", "bin/bash", "/bin/sh"]
            for indicator in cmd_outputs:
                if indicator in body:
                    analysis["exploited"] = True
                    analysis["evidence"].append(f"Command output indicator: {indicator}")
                    analysis["confidence"] = max(analysis["confidence"], 0.9)

        # XSS indicators
        if "xss" in vuln_id:
            if payload.lower() in body:
                analysis["exploited"] = True
                analysis["evidence"].append("Payload reflected in response (XSS)")
                analysis["confidence"] = max(analysis["confidence"], 0.85)

        # Path traversal indicators
        if "traversal" in vuln_id or "lfi" in vuln_id or "file_read" in vuln_id:
            file_indicators = ["root:x:", "[fonts]", "[pid_max]", "daemon:", "mysql:"]
            for indicator in file_indicators:
                if indicator in body:
                    analysis["exploited"] = True
                    analysis["evidence"].append(f"File content indicator: {indicator}")
                    analysis["confidence"] = max(analysis["confidence"], 0.9)

        # Deserialization indicators
        if "deserialization" in vuln_id or "yaml" in vuln_id:
            deser_indicators = ["__reduce__", "__import__", "subprocess", "os.system"]
            for indicator in deser_indicators:
                if indicator in body:
                    analysis["exploited"] = True
                    analysis["evidence"].append(f"Deserialization indicator: {indicator}")
                    analysis["confidence"] = max(analysis["confidence"], 0.85)

        # SSRF indicators
        if "ssrf" in vuln_id:
            ssrf_indicators = ["169.254.169.254", "metadata", "ami-id", "instance-id"]
            for indicator in ssrf_indicators:
                if indicator in body:
                    analysis["exploited"] = True
                    analysis["evidence"].append(f"SSRF indicator: {indicator}")
                    analysis["confidence"] = max(analysis["confidence"], 0.9)

        # Generic success indicators
        if status == 200 and not analysis["exploited"]:
            # Check for unusual response patterns
            if "error" not in body and "invalid" not in body:
                analysis["evidence"].append(f"HTTP {status} - request processed normally")
                analysis["confidence"] = max(analysis["confidence"], 0.3)

        return analysis

    def stop_target(self, container_name: str):
        """Stop and remove a target container."""
        self.executor.execute_shell_command(
            f"docker stop {container_name} 2>/dev/null; docker rm {container_name} 2>/dev/null",
            timeout=30,
        )
        if container_name in self._targets:
            self._targets[container_name].status = "stopped"

    def cleanup_all(self):
        """Clean up all VOS target containers."""
        self.executor.execute_shell_command(
            f"docker ps -aq --filter 'name={self.container_prefix}' | xargs -r docker rm -f",
            timeout=60,
        )
        self.executor.execute_shell_command(
            f"docker network rm {self.network_name} 2>/dev/null",
            timeout=15,
        )
        self._targets.clear()

    def list_targets(self) -> list[DockerTargetInfo]:
        """List all managed targets."""
        return list(self._targets.values())

    def get_target(self, container_name: str) -> Optional[DockerTargetInfo]:
        """Get a target by container name."""
        return self._targets.get(container_name)

    # === Helper methods for auto-detection ===

    def _detect_install_command(self, repo_path: Path, language: str) -> str:
        """Detect the install command based on repo contents."""
        if language == "nodejs" or (repo_path / "package.json").exists():
            return "npm install --production 2>/dev/null || npm install"
        elif language == "python" or (repo_path / "requirements.txt").exists():
            return "pip install -r requirements.txt 2>/dev/null || pip install -e ."
        elif language == "php" or (repo_path / "composer.json").exists():
            return "composer install --no-dev"
        elif language == "go" or (repo_path / "go.mod").exists():
            return "go mod download"
        return ""

    def _detect_build_command(self, repo_path: Path, language: str) -> str:
        """Detect the build command."""
        if language == "nodejs":
            pkg_json = repo_path / "package.json"
            if pkg_json.exists():
                try:
                    pkg = json.loads(pkg_json.read_text())
                    scripts = pkg.get("scripts", {})
                    if "build" in scripts:
                        return "npm run build"
                    if "build:server" in scripts:
                        return "npm run build:server"
                except Exception:
                    pass
            return ""
        elif language == "go":
            return "go build -o app ."
        elif language == "java":
            if (repo_path / "pom.xml").exists():
                return "mvn package -DskipTests"
            if (repo_path / "build.gradle").exists():
                return "gradle build -x test"
        return ""

    def _detect_run_command(self, repo_path: Path, language: str) -> str:
        """Detect the run command."""
        if language == "nodejs":
            pkg_json = repo_path / "package.json"
            if pkg_json.exists():
                try:
                    pkg = json.loads(pkg_json.read_text())
                    scripts = pkg.get("scripts", {})
                    if "start" in scripts:
                        return "npm start"
                    if "serve" in scripts:
                        return "npm run serve"
                except Exception:
                    pass
            # Try common entry points
            for entry in ["index.js", "app.js", "server.js", "dist/main.js", "build/app.js"]:
                if (repo_path / entry).exists():
                    return f"node {entry}"
            return "node index.js"
        elif language == "python":
            for entry in ["app.py", "main.py", "wsgi.py", "manage.py"]:
                if (repo_path / entry).exists():
                    if entry == "manage.py":
                        return "python manage.py runserver 0.0.0.0:8000"
                    return f"python {entry}"
            # Try uvicorn/gunicorn
            if (repo_path / "requirements.txt").exists():
                reqs = (repo_path / "requirements.txt").read_text().lower()
                if "fastapi" in reqs or "uvicorn" in reqs:
                    return "uvicorn main:app --host 0.0.0.0 --port 8000"
                if "flask" in reqs:
                    return "flask run --host=0.0.0.0 --port=8000"
            return "python app.py"
        elif language == "php":
            return "php -S 0.0.0.0:80 -t /app"
        elif language == "go":
            if (repo_path / "app").exists():
                return "./app"
            return "go run ."
        return ""