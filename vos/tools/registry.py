"""Centralized tool registry with availability checking."""

import logging
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


@dataclass
class Tool:
    """A registered tool."""
    name: str
    description: str
    category: str  # source_analysis, binary_analysis, exploitation, testing, runtime, application
    executable: str
    args_template: list[str] = field(default_factory=list)
    available: bool = False
    version: Optional[str] = None
    timeout: int = 300
    permissions: list[str] = field(default_factory=list)


@dataclass
class ToolResult:
    """Result of a tool execution."""
    tool_name: str
    success: bool
    output: str
    error: str = ""
    exit_code: int = -1
    duration_seconds: float = 0.0
    artifacts: list[str] = field(default_factory=list)


class ToolRegistry:
    """Central registry of available tools."""

    def __init__(self):
        self._tools: dict[str, Tool] = {}
        self._execution_history: list[ToolResult] = []

    def register(self, tool: Tool):
        self._tools[tool.name] = tool

    def check_availability(self, tool: Tool) -> bool:
        if shutil.which(tool.executable):
            tool.available = True
            try:
                result = subprocess.run(
                    [tool.executable, "--version"],
                    capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0:
                    tool.version = (result.stdout.strip() or result.stderr.strip())[:100]
            except Exception:
                pass
            return True

        if Path(tool.executable).exists():
            tool.available = True
            return True

        tool.available = False
        return False

    def discover_tools(self):
        """Discover all available tools on the system."""
        tool_definitions = [
            # === Source Analysis ===
            Tool("semgrep", "Static analysis - finds vulnerabilities", "source_analysis", "semgrep", timeout=600),
            Tool("bandit", "Python security linter", "source_analysis", "bandit"),
            Tool("pylint", "Python linter", "source_analysis", "pylint"),
            Tool("eslint", "JS/TS linter", "source_analysis", "eslint"),
            Tool("grep", "Pattern matching", "source_analysis", "grep"),
            Tool("ripgrep", "Fast pattern matching", "source_analysis", "rg"),
            Tool("ctags", "Code index generator", "source_analysis", "ctags"),
            Tool("cscope", "Code navigation", "source_analysis", "cscope"),

            # === Binary Analysis ===
            Tool("objdump", "Object dump - disassembly", "binary_analysis", "objdump"),
            Tool("readelf", "ELF file analyzer", "binary_analysis", "readelf"),
            Tool("nm", "Symbol table printer", "binary_analysis", "nm"),
            Tool("strings", "String extractor from binaries", "binary_analysis", "strings"),
            Tool("file", "File type identifier", "binary_analysis", "file"),
            Tool("rizin", "Binary analysis framework", "binary_analysis", "rizin"),
            
            Tool("ldd", "Shared library dependencies", "binary_analysis", "ldd"),
            Tool("strace", "System call tracer", "binary_analysis", "strace"),
            Tool("ltrace", "Library call tracer", "binary_analysis", "ltrace"),

            # === Runtime ===
            Tool("python3", "Python interpreter", "runtime", "python3"),
            Tool("node", "Node.js runtime", "runtime", "node"),
            Tool("npm", "Node package manager", "runtime", "npm"),
            Tool("npx", "Node package executor", "runtime", "npx"),
            Tool("docker", "Container runtime", "runtime", "docker"),
            Tool("bash", "Bash shell", "runtime", "bash"),
            Tool("sh", "POSIX shell", "runtime", "sh"),

            # === Testing ===
            Tool("pytest", "Python testing framework", "testing", "pytest"),
            Tool("unittest", "Python unittest", "testing", "python3"),
            Tool("jest", "JS testing framework", "testing", "npx"),
            Tool("mocha", "JS testing framework", "testing", "npx"),

            # === Exploitation ===
            Tool("curl", "HTTP client for testing endpoints", "exploitation", "curl"),
            Tool("wget", "HTTP downloader", "exploitation", "wget"),
            Tool("nc", "Netcat - network testing", "exploitation", "nc"),
            Tool("nmap", "Network scanner", "exploitation", "nmap"),
            Tool("sqlmap", "SQL injection tool", "exploitation", "sqlmap"),
            Tool("hydra", "Password cracker", "exploitation", "hydra"),
            Tool("ffuf", "Web fuzzer", "exploitation", "ffuf"),
            Tool("gobuster", "Directory bruteforcer", "exploitation", "gobuster"),

            # === Application Management ===
            Tool("make", "Build tool", "application", "make"),
            Tool("cargo", "Rust build tool", "application", "cargo"),
            Tool("go", "Go build tool", "application", "go"),
            Tool("mvn", "Maven build tool", "application", "mvn"),
            Tool("gradle", "Gradle build tool", "application", "gradle"),
            Tool("pip", "Python package manager", "application", "pip"),
            Tool("pip3", "Python package manager", "application", "pip3"),
            Tool("yarn", "Yarn package manager", "application", "yarn"),
            Tool("pnpm", "PNPM package manager", "application", "pnpm"),
            Tool("composer", "PHP package manager", "application", "composer"),
            Tool("ruby", "Ruby interpreter", "application", "ruby"),
            Tool("gem", "Ruby package manager", "application", "gem"),
            Tool("java", "Java runtime", "application", "java"),
            Tool("php", "PHP interpreter", "application", "php"),

            # === Network ===
            Tool("ss", "Socket statistics", "network", "ss"),
            Tool("netstat", "Network statistics", "network", "netstat"),
            Tool("lsof", "List open files", "network", "lsof"),
        ]

        for tool_def in tool_definitions:
            self.check_availability(tool_def)
            self.register(tool_def)

        available = sum(1 for t in self._tools.values() if t.available)
        logger.info(f"Discovered {available}/{len(self._tools)} tools")

    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    def list_available(self) -> list[Tool]:
        return [t for t in self._tools.values() if t.available]

    def list_all(self) -> list[Tool]:
        return list(self._tools.values())

    def list_by_category(self, category: str) -> list[Tool]:
        return [t for t in self._tools.values() if t.category == category and t.available]

    def get_history(self) -> list[ToolResult]:
        return self._execution_history.copy()

    def record_execution(self, result: ToolResult):
        self._execution_history.append(result)