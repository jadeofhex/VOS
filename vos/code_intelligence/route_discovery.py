"""Route and endpoint discovery."""

import logging
import re
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class RouteDiscovery:
    """Discovers API routes and endpoints from source code."""

    # Framework-specific route patterns
    ROUTE_PATTERNS = {
        "flask": [
            r"@app\.route\(['\"]([^'\"]+)['\"]",
            r"@app\.get\(['\"]([^'\"]+)['\"]",
            r"@app\.post\(['\"]([^'\"]+)['\"]",
            r"@app\.put\(['\"]([^'\"]+)['\"]",
            r"@app\.delete\(['\"]([^'\"]+)['\"]",
        ],
        "django": [
            r"urlpatterns?\s*=\s*\[",
            r"path\(['\"]([^'\"]+)['\"]",
            r"re_path\(['\"]([^'\"]+)['\"]",
        ],
        "fastapi": [
            r"@app\.(get|post|put|delete|patch)\(['\"]([^'\"]+)['\"]",
            r"@router\.(get|post|put|delete|patch)\(['\"]([^'\"]+)['\"]",
        ],
        "express": [
            r"app\.(get|post|put|delete|patch)\(['\"]([^'\"]+)['\"]",
            r"router\.(get|post|put|delete|patch)\(['\"]([^'\"]+)['\"]",
        ],
        "express_js": [
            r"(?:app|router|server)\.(get|post|put|delete|patch)\(\s*['\"]([^'\"]+)['\"]",
        ],
    }

    # Directories that never contain application route source
    SKIP_DIRS = {
        "node_modules", ".git", "dist", "build", "coverage", ".next",
        "vendor", "__pycache__", "venv", ".venv", "bower_components",
    }
    PYTHON_SUFFIXES = {".py"}
    JS_SUFFIXES = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}

    def __init__(self, repo_path: Path):
        self.repo_path = Path(repo_path)

    def discover_routes(self, framework: Optional[str] = None) -> list[dict]:
        """Discover routes in the repository (Python and JS/TS sources)."""
        routes: list[dict] = []

        try:
            candidates = sorted(self.repo_path.rglob("*"))
        except OSError as e:
            logger.error(f"Error walking repository {self.repo_path}: {e}")
            return routes

        for file_path in candidates:
            try:
                if not file_path.is_file():
                    continue
                if any(part in self.SKIP_DIRS for part in file_path.parts):
                    continue

                suffix = file_path.suffix
                if suffix in self.PYTHON_SUFFIXES:
                    frameworks = ["flask", "django", "fastapi"]
                elif suffix in self.JS_SUFFIXES:
                    frameworks = ["express", "express_js"]
                else:
                    continue

                content = file_path.read_text(encoding="utf-8", errors="ignore")

                for fw in frameworks:
                    if framework and fw != framework:
                        continue
                    patterns = self.ROUTE_PATTERNS.get(fw, [])
                    file_routes = self._extract_routes_from_file(content, file_path, fw, patterns)
                    # Avoid duplicate routes when the same pattern matched twice
                    existing = {
                        (r["path"], r["method"], r["file"], r["line"])
                        for r in routes
                    }
                    for route in file_routes:
                        key = (route["path"], route["method"], route["file"], route["line"])
                        if key not in existing:
                            routes.append(route)
                            existing.add(key)

            except Exception as e:
                logger.error(f"Error discovering routes in {file_path}: {e}")

        return routes

    def _extract_routes_from_file(
        self,
        content: str,
        file_path: Path,
        framework: str,
        patterns: list[str],
    ) -> list[dict]:
        """Extract routes from a file."""
        routes = []

        for pattern in patterns:
            matches = re.finditer(pattern, content, re.MULTILINE)

            for match in matches:
                # Extract route path (usually the last capture group)
                route_path = None

                for i in range(match.lastindex or 0, 0, -1):
                    captured = match.group(i)
                    if captured and not captured.startswith(('app', 'router', 'get', 'post')):
                        route_path = captured
                        break

                if route_path:
                    # Find the line number
                    line_num = content[:match.start()].count('\n') + 1

                    # Try to find the function name (next def after the decorator)
                    func_name = self._find_function_after_decorator(content, match.end())

                    routes.append({
                        "path": route_path,
                        "method": self._extract_http_method(pattern, match),
                        "file": str(file_path),
                        "line": line_num,
                        "handler": func_name,
                        "framework": framework,
                    })

        return routes

    def _extract_http_method(self, pattern: str, match) -> str:
        """Extract HTTP method from the pattern or a captured method group."""
        if match.re.groups >= 2:
            first = match.group(1)
            if first and first.upper() in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
                return first.upper()
        if ".get(" in pattern:
            return "GET"
        elif ".post(" in pattern:
            return "POST"
        elif ".put(" in pattern:
            return "PUT"
        elif ".delete(" in pattern:
            return "DELETE"
        elif ".patch(" in pattern:
            return "PATCH"
        else:
            return "GET"  # Default

    def _find_function_after_decorator(self, content: str, position: int) -> Optional[str]:
        """Find function definition after a decorator."""
        # Look for 'def function_name(' after the position
        remaining = content[position:]

        # Find next function definition
        match = re.search(r'def\s+(\w+)\s*\(', remaining)

        if match:
            return match.group(1)

        return None

    def build_route_map(self, routes: list[dict]) -> dict:
        """Build a map of routes for quick lookup."""
        route_map = {}

        for route in routes:
            path = route.get("path")
            if path:
                if path not in route_map:
                    route_map[path] = []
                route_map[path].append(route)

        return route_map