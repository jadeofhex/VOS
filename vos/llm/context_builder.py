"""Context builder for LLM prompts."""

import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class ContextBuilder:
    """Builds context for LLM prompts from code analysis."""

    def __init__(self, max_context_tokens: int = 100000):
        self.max_context_tokens = max_context_tokens

    def build_analysis_context(
        self,
        repository_path: Path,
        file_path: Optional[Path] = None,
        include_routes: bool = True,
        include_dependencies: bool = True,
        include_security_patterns: bool = True,
    ) -> str:
        """Build comprehensive context for security analysis."""
        context_parts = []

        # Repository overview
        context_parts.append(self._build_repo_overview(repository_path))

        # Specific file context
        if file_path and file_path.exists():
            context_parts.append(self._build_file_context(file_path))

        # Route information
        if include_routes:
            context_parts.append(self._build_routes_context(repository_path))

        # Dependencies
        if include_dependencies:
            context_parts.append(self._build_dependencies_context(repository_path))

        # Security patterns
        if include_security_patterns:
            context_parts.append(self._build_security_context(repository_path))

        # Combine and truncate if needed
        full_context = "\n\n".join(context_parts)

        # Rough token estimation (4 chars per token)
        estimated_tokens = len(full_context) // 4

        if estimated_tokens > self.max_context_tokens:
            logger.warning(
                f"Context too large ({estimated_tokens} tokens), truncating"
            )
            # Truncate to fit
            max_chars = self.max_context_tokens * 4
            full_context = full_context[:max_chars]

        return full_context

    def _build_repo_overview(self, repo_path: Path) -> str:
        """Build repository overview."""
        from vos.repository import RepositoryMetadata

        metadata = RepositoryMetadata(repo_path)
        meta = metadata.extract()

        overview = ["## Repository Overview\n"]
        overview.append(f"Path: {repo_path}")
        overview.append(f"Files: {meta.get('total_files', 0)}")
        overview.append(f"Size: {meta.get('total_size_bytes', 0) / 1024 / 1024:.2f} MB")

        # Languages
        by_ext = meta.get("by_extension", {})
        if by_ext:
            overview.append("\nLanguages:")
            for ext, count in sorted(by_ext.items(), key=lambda x: x[1], reverse=True)[:5]:
                overview.append(f"  {ext}: {count} files")

        return "\n".join(overview)

    def _build_file_context(self, file_path: Path) -> str:
        """Build context for a specific file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")

            # Truncate very large files
            if len(content) > 50000:
                content = content[:50000] + "\n... [truncated]"

            return f"## File: {file_path.name}\n\n```\n{content}\n```"

        except Exception as e:
            logger.error(f"Error reading file {file_path}: {e}")
            return ""

    def _build_routes_context(self, repo_path: Path) -> str:
        """Build routes context."""
        from vos.code_intelligence import RouteDiscovery

        try:
            discovery = RouteDiscovery(repo_path)
            routes = discovery.discover_routes()

            if not routes:
                return ""

            context = ["## API Routes\n"]

            for route in routes[:50]:  # Limit to 50 routes
                context.append(
                    f"{route.get('method', 'GET'):6} {route.get('path', '')} -> {route.get('handler', '')}"
                )

            return "\n".join(context)

        except Exception as e:
            logger.error(f"Error building routes context: {e}")
            return ""

    def _build_dependencies_context(self, repo_path: Path) -> str:
        """Build dependencies context."""
        from vos.repository import RepositoryMetadata

        metadata = RepositoryMetadata(repo_path)
        meta = metadata.extract()

        package_managers = meta.get("package_managers", {})

        if not package_managers:
            return ""

        context = ["## Dependencies\n"]

        for lang, info in package_managers.items():
            context.append(f"\n{lang.upper()}:")
            context.append(f"  Type: {info.get('type', 'unknown')}")
            context.append(f"  File: {info.get('file', 'unknown')}")

        return "\n".join(context)

    def _build_security_context(self, repo_path: Path) -> str:
        """Build security patterns context."""
        from vos.code_intelligence.security_patterns import SecurityPatternDetector

        try:
            detector = SecurityPatternDetector()

            # Scan a few key files
            patterns = []
            for ext in [".py", ".js", ".ts"]:
                for file_path in repo_path.rglob(f"*{ext}"):
                    if len(patterns) > 100:  # Limit
                        break

                    try:
                        content = file_path.read_text(encoding="utf-8", errors="ignore")
                        file_patterns = detector.detect_patterns(content, str(file_path))
                        patterns.extend(file_patterns)
                    except Exception:
                        continue

            if not patterns:
                return ""

            context = ["## Security Patterns Detected\n"]

            # Group by severity
            critical = [p for p in patterns if p.get("severity") == "critical"]
            high = [p for p in patterns if p.get("severity") == "high"]
            medium = [p for p in patterns if p.get("severity") == "medium"]

            if critical:
                context.append(f"\n### Critical ({len(critical)})")
                for p in critical[:10]:
                    context.append(f"  - {p.get('function')} in {p.get('file')}:{p.get('line')}")

            if high:
                context.append(f"\n### High ({len(high)})")
                for p in high[:10]:
                    context.append(f"  - {p.get('function')} in {p.get('file')}:{p.get('line')}")

            if medium:
                context.append(f"\n### Medium ({len(medium)})")
                for p in medium[:10]:
                    context.append(f"  - {p.get('function')} in {p.get('file')}:{p.get('line')}")

            return "\n".join(context)

        except Exception as e:
            logger.error(f"Error building security context: {e}")
            return ""