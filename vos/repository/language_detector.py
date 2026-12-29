"""Programming language detection."""

import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class LanguageDetector:
    """Detects programming languages in a repository."""

    # Language file extensions
    LANGUAGE_EXTENSIONS = {
        ".py": "python",
        ".pyw": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".java": "java",
        ".php": "php",
        ".php4": "php",
        ".php5": "php",
        ".go": "go",
        ".rs": "rust",
        ".c": "c",
        ".h": "c",
        ".cpp": "cpp",
        ".cxx": "cpp",
        ".cc": "cpp",
        ".hpp": "cpp",
        ".hxx": "cpp",
        ".cs": "csharp",
        ".rb": "ruby",
        ".swift": "swift",
        ".kt": "kotlin",
        ".kts": "kotlin",
        ".scala": "scala",
        ".pl": "perl",
        ".pm": "perl",
        ".sh": "shell",
        ".bash": "shell",
        ".zsh": "shell",
        ".fish": "shell",
        ".r": "r",
        ".m": "matlab",
        ".sql": "sql",
        ".html": "html",
        ".htm": "html",
        ".css": "css",
        ".scss": "scss",
        ".sass": "sass",
        ".less": "less",
    }

    def __init__(self, repo_path: Path):
        self.repo_path = Path(repo_path)

    def detect(self) -> dict[str, float]:
        """Detect languages and their percentages.

        Returns:
            Dictionary mapping language names to percentages
        """
        language_stats = self._count_files_by_language()

        if not language_stats:
            return {}

        total_files = sum(stats["count"] for stats in language_stats.values())

        result = {}
        for lang, stats in language_stats.items():
            percentage = (stats["count"] / total_files) * 100
            result[lang] = round(percentage, 2)

        return result

    def _count_files_by_language(self) -> dict[str, dict]:
        """Count files by language."""
        stats = {}

        try:
            for file_path in self.repo_path.rglob("*"):
                if not file_path.is_file():
                    continue

                # Skip common non-source directories
                if any(part in file_path.parts for part in [
                    ".git", "node_modules", "__pycache__", ".venv", "venv",
                    "dist", "build", ".pytest_cache", ".mypy_cache"
                ]):
                    continue

                ext = file_path.suffix.lower()
                if ext in self.LANGUAGE_EXTENSIONS:
                    language = self.LANGUAGE_EXTENSIONS[ext]

                    if language not in stats:
                        stats[language] = {"count": 0, "size": 0}

                    stats[language]["count"] += 1
                    stats[language]["size"] += file_path.stat().st_size

        except Exception as e:
            logger.error(f"Error detecting languages: {e}")

        return stats

    def get_primary_language(self) -> Optional[str]:
        """Get the primary programming language."""
        languages = self.detect()

        if not languages:
            return None

        return max(languages.items(), key=lambda x: x[1])[0]

    def get_language_files(self, language: str) -> list[Path]:
        """Get all files of a specific language."""
        files = []

        # Find extensions for this language
        extensions = [
            ext for ext, lang in self.LANGUAGE_EXTENSIONS.items()
            if lang == language
        ]

        if not extensions:
            return files

        try:
            for file_path in self.repo_path.rglob("*"):
                if file_path.is_file() and file_path.suffix.lower() in extensions:
                    # Skip common non-source directories
                    if any(part in file_path.parts for part in [
                        ".git", "node_modules", "__pycache__", ".venv", "venv"
                    ]):
                        continue
                    files.append(file_path)

        except Exception as e:
            logger.error(f"Error getting language files: {e}")

        return files