"""Application lifecycle agent - builds, runs, and tests target applications."""

import asyncio
import logging
import os
import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from vos.tools.registry import ToolRegistry, ToolResult
from vos.tools.executor import ToolExecutor

logger = logging.getLogger(__name__)


@dataclass
class AppInfo:
    """Information about a target application."""
    name: str = ""
    language: str = ""
    framework: str = ""
    build_command: str = ""
    run_command: str = ""
    test_command: str = ""
    install_command: str = ""
    port: int = 8080
    host: str = "127.0.0.1"
    entry_point: str = ""
    config_files: list[str] = field(default_factory=list)
    dependency_files: list[str] = field(default_factory=list)
    readme_content: str = ""
    help_output: str = ""
    env_vars: dict[str, str] = field(default_factory=dict)


class ApplicationAgent:
    """Agent that builds, runs, and tests target applications.

    This agent can:
    - Read README/docs to understand how to build and run the app
    - Detect the language/framework and choose appropriate commands
    - Install dependencies
    - Build/compile the application
    - Start the application as a background process
    - Wait for it to be ready (health check)
    - Interact with it (HTTP requests, CLI commands)
    - Run tests against it
    - Stop the application cleanly
    """

    def __init__(
        self,
        repo_path: Path,
        executor: ToolExecutor,
        registry: ToolRegistry,
    ):
        self.repo_path = Path(repo_path)
        self.executor = executor
        self.registry = registry
        self.app_info = AppInfo()
        self.process: Optional[subprocess.Popen] = None
        self.workspace = Path("/tmp/vos_app_workspace")
        self.workspace.mkdir(parents=True, exist_ok=True)

    async def analyze_application(self) -> AppInfo:
        """Analyze the repository to understand the application."""
        info = self.app_info

        # Read README
        for readme_name in ["README.md", "README.rst", "README.txt", "README", "readme.md"]:
            readme_path = self.repo_path / readme_name
            if readme_path.exists():
                info.readme_content = readme_path.read_text(errors="ignore")[:5000]
                break

        # Detect language from manifest files
        manifest_map = {
            "package.json": ("nodejs", "npm install", "npm start"),
            "requirements.txt": ("python", "pip install -r requirements.txt", ""),
            "setup.py": ("python", "pip install -e .", ""),
            "pyproject.toml": ("python", "pip install -e .", ""),
            "Pipfile": ("python", "pipenv install", ""),
            "Cargo.toml": ("rust", "cargo build --release", "cargo run"),
            "go.mod": ("go", "go build", "go run ."),
            "pom.xml": ("java", "mvn package", "java -jar target/*.jar"),
            "build.gradle": ("java", "gradle build", "gradle run"),
            "composer.json": ("php", "composer install", "php -S localhost:8080"),
            "Gemfile": ("ruby", "bundle install", "ruby app.rb"),
            "Makefile": ("", "make", "make run"),
            "Dockerfile": ("docker", "docker build -t app .", "docker run -p 8080:8080 app"),
            "docker-compose.yml": ("docker", "docker-compose up", ""),
            "docker-compose.yaml": ("docker", "docker-compose up", ""),
        }

        for manifest, (lang, install_cmd, run_cmd) in manifest_map.items():
            manifest_path = self.repo_path / manifest
            if manifest_path.exists():
                info.language = lang
                info.install_command = install_cmd
                info.run_command = run_cmd
                info.dependency_files.append(manifest)

                # Parse package.json for more info
                if manifest == "package.json":
                    import json
                    try:
                        pkg = json.loads(manifest_path.read_text())
                        info.name = pkg.get("name", "")
                        scripts = pkg.get("scripts", {})
                        if "start" in scripts:
                            info.run_command = f"npm start"
                        if "dev" in scripts:
                            info.run_command = f"npm run dev"
                        if "build" in scripts:
                            info.build_command = "npm run build"
                        if "test" in scripts:
                            info.test_command = "npm test"
                    except Exception:
                        pass

                # Parse requirements.txt
                if manifest == "requirements.txt":
                    content = manifest_path.read_text()
                    if "flask" in content.lower():
                        info.framework = "flask"
                        info.run_command = "flask run"
                    elif "django" in content.lower():
                        info.framework = "django"
                        info.run_command = "python manage.py runserver"
                    elif "fastapi" in content.lower():
                        info.framework = "fastapi"
                        info.run_command = "uvicorn main:app --host 0.0.0.0"
                    elif "starlette" in content.lower():
                        info.framework = "starlette"
                        info.run_command = "uvicorn main:app --host 0.0.0.0"

                break

        # Look for entry points
        entry_candidates = [
            "main.py", "app.py", "index.js", "server.js", "app.js",
            "manage.py", "wsgi.py", "asgi.py", "main.go", "src/index.ts",
            "src/main.rs", "src/index.tsx",
        ]
        for candidate in entry_candidates:
            if (self.repo_path / candidate).exists():
                info.entry_point = candidate
                break

        # Look for config files
        config_candidates = [
            ".env", ".env.example", "config.py", "settings.py",
            "config.json", "config.yaml", "config.yml",
            "docker-compose.yml", "docker-compose.yaml",
        ]
        for candidate in config_candidates:
            if (self.repo_path / candidate).exists():
                info.config_files.append(candidate)

        # Try to get help output
        if info.run_command:
            try:
                result = self.executor.execute_shell_command(
                    f"cd {self.repo_path} && {info.run_command} --help 2>&1 || true",
                    timeout=15,
                )
                info.help_output = result.output[:2000]
            except Exception:
                pass

        return info

    async def install_dependencies(self) -> ToolResult:
        """Install application dependencies."""
        if not self.app_info.install_command:
            return ToolResult(
                tool_name="install",
                success=False,
                output="",
                error="No install command detected",
            )

        result = self.executor.execute_shell_command(
            f"cd {self.repo_path} && {self.app_info.install_command}",
            timeout=300,
        )
        return result

    async def build_application(self) -> ToolResult:
        """Build/compile the application."""
        if not self.app_info.build_command:
            # Try language-specific defaults
            if self.app_info.language == "rust":
                self.app_info.build_command = "cargo build --release"
            elif self.app_info.language == "go":
                self.app_info.build_command = "go build"
            elif self.app_info.language == "java":
                self.app_info.build_command = "mvn package -DskipTests"
            else:
                return ToolResult(
                    tool_name="build",
                    success=True,
                    output="No build step needed",
                )

        result = self.executor.execute_shell_command(
            f"cd {self.repo_path} && {self.app_info.build_command}",
            timeout=600,
        )
        return result

    async def start_application(self) -> ToolResult:
        """Start the application as a background process."""
        if not self.app_info.run_command:
            return ToolResult(
                tool_name="start",
                success=False,
                output="",
                error="No run command detected",
            )

        # Start as background process
        try:
            self.process = subprocess.Popen(
                self.app_info.run_command,
                shell=True,
                cwd=str(self.repo_path),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=os.setsid,  # New process group for clean kill
            )

            # Wait for the app to start
            await asyncio.sleep(3)

            if self.process.poll() is not None:
                # Process exited immediately
                stdout = self.process.stdout.read().decode() if self.process.stdout else ""
                stderr = self.process.stderr.read().decode() if self.process.stderr else ""
                return ToolResult(
                    tool_name="start",
                    success=False,
                    output=stdout,
                    error=stderr or "Application exited immediately",
                )

            return ToolResult(
                tool_name="start",
                success=True,
                output=f"Application started (PID: {self.process.pid})",
            )

        except Exception as e:
            return ToolResult(
                tool_name="start",
                success=False,
                output="",
                error=str(e),
            )

    async def wait_for_ready(self, timeout: int = 30) -> bool:
        """Wait for the application to be ready to accept connections."""
        # Try to connect to the expected port
        import socket

        start_time = time.time()
        while time.time() - start_time < timeout:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((self.app_info.host, self.app_info.port))
                sock.close()
                if result == 0:
                    return True
            except Exception:
                pass
            await asyncio.sleep(1)

        return False

    async def make_request(self, method: str, path: str, data: Optional[str] = None, headers: Optional[dict] = None) -> dict:
        """Make an HTTP request to the running application."""
        import httpx

        url = f"http://{self.app_info.host}:{self.app_info.port}{path}"

        try:
            async with httpx.AsyncClient(timeout=30) as client:
                if method == "GET":
                    response = await client.get(url, headers=headers or {})
                elif method == "POST":
                    response = await client.post(url, content=data, headers=headers or {})
                elif method == "PUT":
                    response = await client.put(url, content=data, headers=headers or {})
                elif method == "DELETE":
                    response = await client.delete(url, headers=headers or {})
                else:
                    return {"error": f"Unsupported method: {method}"}

                return {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "body": response.text[:5000],
                    "url": url,
                }
        except Exception as e:
            return {"error": str(e)}

    async def run_test(self, test_code: str, test_name: str = "test") -> ToolResult:
        """Run a test against the application."""
        test_file = self.workspace / f"{test_name}.py"
        test_file.write_text(test_code)

        result = self.executor.execute_python_script(
            test_code,
            timeout=60,
            cwd=self.repo_path,
        )
        return result

    async def run_semgrep(self, rules: Optional[list[str]] = None) -> ToolResult:
        """Run semgrep static analysis on the repository."""
        target = str(self.repo_path)
        cmd = f"cd {self.repo_path} && semgrep --json --config auto {target}"

        if rules:
            for rule in rules:
                cmd += f" --config {rule}"

        result = self.executor.execute_shell_command(cmd, timeout=300)
        return result

    async def run_bandit(self) -> ToolResult:
        """Run bandit Python security linter."""
        result = self.executor.execute_shell_command(
            f"cd {self.repo_path} && bandit -r . -f json 2>/dev/null || bandit -r .",
            timeout=120,
        )
        return result

    async def run_nmap(self) -> ToolResult:
        """Scan for open ports on the running application."""
        result = self.executor.execute_shell_command(
            f"nmap -sV -p 1-65535 {self.app_info.host} 2>/dev/null || echo 'nmap not available'",
            timeout=120,
        )
        return result

    async def explore_endpoints(self) -> list[dict]:
        """Discover and test API endpoints."""
        endpoints = []

        # Common endpoints to test
        common_paths = [
            "/", "/api", "/api/v1", "/admin", "/login", "/health",
            "/status", "/docs", "/swagger", "/openapi.json",
            "/.env", "/config", "/debug", "/metrics",
        ]

        for path in common_paths:
            result = await self.make_request("GET", path)
            if "status_code" in result and result["status_code"] < 500:
                endpoints.append({
                    "path": path,
                    "method": "GET",
                    "status": result["status_code"],
                    "size": len(result.get("body", "")),
                })

        return endpoints

    def stop_application(self):
        """Stop the running application."""
        if self.process:
            try:
                os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
                self.process.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.process.pid), signal.SIGKILL)
                except Exception:
                    pass
            self.process = None

    async def full_lifecycle(self) -> dict:
        """Run the full application lifecycle: analyze, install, build, start, test, stop."""
        results = {}

        # 1. Analyze
        print("[APP] Analyzing application...")
        info = await self.analyze_application()
        results["analysis"] = {
            "language": info.language,
            "framework": info.framework,
            "name": info.name,
            "entry_point": info.entry_point,
            "install_command": info.install_command,
            "run_command": info.run_command,
        }
        print(f"[APP] Language: {info.language}, Framework: {info.framework}")

        # 2. Install dependencies
        if info.install_command:
            print(f"[APP] Installing dependencies: {info.install_command}")
            result = await self.install_dependencies()
            results["install"] = {"success": result.success, "output": result.output[:500]}
            print(f"[APP] Install: {'✓' if result.success else '✗'}")

        # 3. Build
        print("[APP] Building application...")
        result = await self.build_application()
        results["build"] = {"success": result.success, "output": result.output[:500]}
        print(f"[APP] Build: {'✓' if result.success else '✗'}")

        # 4. Start
        print("[APP] Starting application...")
        result = await self.start_application()
        results["start"] = {"success": result.success, "output": result.output[:500]}
        print(f"[APP] Start: {'✓' if result.success else '✗'}")

        if result.success:
            # 5. Wait for ready
            print(f"[APP] Waiting for app on {info.host}:{info.port}...")
            ready = await self.wait_for_ready(timeout=15)
            results["ready"] = ready
            print(f"[APP] Ready: {'✓' if ready else '✗ (timeout)'}")

            if ready:
                # 6. Explore endpoints
                print("[APP] Exploring endpoints...")
                endpoints = await self.explore_endpoints()
                results["endpoints"] = endpoints
                print(f"[APP] Found {len(endpoints)} accessible endpoints")

                # 7. Run security tests
                print("[APP] Running security tests...")
                semgrep_result = await self.run_semgrep()
                results["semgrep"] = {"success": semgrep_result.success, "output": semgrep_result.output[:1000]}
                print(f"[APP] Semgrep: {'✓' if semgrep_result.success else '✗'}")

        # 8. Stop
        print("[APP] Stopping application...")
        self.stop_application()
        results["stopped"] = True
        print("[APP] Stopped")

        return results