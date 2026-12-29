"""Framework and ecosystem detection."""

import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class FrameworkDetector:
    """Detects frameworks and major libraries in a repository."""

    # Framework indicators
    FRAMEWORK_INDICATORS = {
        # Python frameworks
        "django": {
            "files": ["manage.py", "settings.py"],
            "imports": ["django", "from django"],
            "config": ["settings.py", "urls.py", "wsgi.py"],
        },
        "flask": {
            "files": ["app.py"],
            "imports": ["flask", "from flask"],
            "config": ["config.py"],
        },
        "fastapi": {
            "imports": ["fastapi", "from fastapi"],
            "config": [],
        },
        "starlette": {
            "imports": ["starlette", "from starlette"],
        },

        # JavaScript/TypeScript frameworks
        "express": {
            "imports": ["express", "require('express')", "from 'express'"],
            "config": [],
        },
        "next": {
            "files": ["next.config.js", "next.config.mjs"],
            "imports": ["next", "from 'next'"],
        },
        "nuxt": {
            "files": ["nuxt.config.js", "nuxt.config.ts"],
            "imports": ["nuxt", "from 'nuxt'"],
        },
        "nestjs": {
            "imports": ["@nestjs/", "from '@nestjs/"],
            "config": ["nest-cli.json"],
        },
        "react": {
            "imports": ["react", "from 'react'"],
            "files": [],
        },
        "vue": {
            "imports": ["vue", "from 'vue'"],
            "files": ["vue.config.js"],
        },
        "angular": {
            "files": ["angular.json"],
            "imports": ["@angular/"],
        },

        # Java frameworks
        "spring": {
            "imports": ["org.springframework", "import org.springframework"],
            "config": ["application.properties", "application.yml"],
        },
        "spring_boot": {
            "imports": ["org.springframework.boot"],
            "files": [],
        },

        # PHP frameworks
        "laravel": {
            "files": ["artisan"],
            "imports": ["Illuminate\\", "use Illuminate"],
        },
        "symfony": {
            "files": ["bin/console"],
            "imports": ["Symfony\\", "use Symfony"],
        },

        # Go frameworks
        "gin": {
            "imports": ["github.com/gin-gonic/gin"],
        },
        "echo": {
            "imports": ["github.com/labstack/echo"],
        },

        # C# frameworks
        "aspnet": {
            "files": ["Startup.cs", "Program.cs"],
            "imports": ["Microsoft.AspNetCore"],
        },
    }

    def __init__(self, repo_path: Path):
        self.repo_path = Path(repo_path)

    def detect(self) -> list[dict[str, any]]:
        """Detect frameworks in the repository.

        Returns:
            List of detected frameworks with confidence scores
        """
        detected = []

        for framework, indicators in self.FRAMEWORK_INDICATORS.items():
            confidence = self._calculate_confidence(framework, indicators)

            if confidence > 0:
                detected.append({
                    "name": framework,
                    "confidence": confidence,
                    "evidence": self._gather_evidence(framework, indicators),
                })

        # Sort by confidence
        detected.sort(key=lambda x: x["confidence"], reverse=True)

        return detected

    def _calculate_confidence(
        self,
        framework: str,
        indicators: dict[str, list[str]],
    ) -> float:
        """Calculate confidence score for a framework."""
        score = 0.0
        max_score = 0.0

        # Check for indicator files
        if "files" in indicators:
            max_score += len(indicators["files"]) * 0.3
            for file_pattern in indicators["files"]:
                if self._file_exists(file_pattern):
                    score += 0.3

        # Check for imports
        if "imports" in indicators:
            max_score += len(indicators["imports"]) * 0.4
            if self._contains_imports(indicators["imports"]):
                score += 0.4

        # Check for config files
        if "config" in indicators:
            max_score += len(indicators["config"]) * 0.3
            for config_file in indicators["config"]:
                if self._file_exists(config_file):
                    score += 0.3

        # Normalize to 0-1
        if max_score == 0:
            return 0.0

        return min(score / max_score, 1.0)

    def _file_exists(self, pattern: str) -> bool:
        """Check if a file pattern exists in the repository."""
        # Simple glob matching
        matches = list(self.repo_path.rglob(pattern))
        return len(matches) > 0

    def _contains_imports(self, import_patterns: list[str]) -> bool:
        """Check if any source files contain the import patterns."""
        # Check common source file extensions
        source_extensions = [".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php", ".go", ".cs"]

        for ext in source_extensions:
            try:
                for file_path in self.repo_path.rglob(f"*{ext}"):
                    if not file_path.is_file():
                        continue

                    # Skip large files
                    if file_path.stat().st_size > 1_000_000:
                        continue

                    try:
                        content = file_path.read_text(encoding="utf-8", errors="ignore")

                        for pattern in import_patterns:
                            if pattern in content:
                                return True

                    except Exception:
                        continue

            except Exception:
                continue

        return False

    def _gather_evidence(
        self,
        framework: str,
        indicators: dict[str, list[str]],
    ) -> dict[str, list[str]]:
        """Gather evidence for framework detection."""
        evidence = {
            "files": [],
            "imports_found": [],
            "config_files": [],
        }

        # Check files
        if "files" in indicators:
            for file_pattern in indicators["files"]:
                matches = list(self.repo_path.rglob(file_pattern))
                evidence["files"].extend([str(m) for m in matches[:3]])

        # Check imports
        if "imports" in indicators:
            # Just note that imports were found
            if self._contains_imports(indicators["imports"]):
                evidence["imports_found"] = ["Found framework imports"]

        # Check config files
        if "config" in indicators:
            for config_file in indicators["config"]:
                if self._file_exists(config_file):
                    evidence["config_files"].append(config_file)

        return evidence

    def get_primary_framework(self) -> Optional[str]:
        """Get the primary framework."""
        frameworks = self.detect()

        if not frameworks:
            return None

        # Return framework with highest confidence
        return frameworks[0]["name"] if frameworks[0]["confidence"] > 0.5 else None