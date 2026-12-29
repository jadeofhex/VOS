"""Repository metadata extraction."""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from vos.repository.git import GitRepository

logger = logging.getLogger(__name__)


class RepositoryMetadata:
    """Extracts and manages repository metadata."""

    def __init__(self, repo_path: Path):
        self.repo_path = Path(repo_path)
        self.git = GitRepository(repo_path)

    def extract(self) -> dict[str, Any]:
        """Extract comprehensive repository metadata."""
        metadata = {
            "path": str(self.repo_path),
            "extracted_at": datetime.utcnow().isoformat(),
        }

        # Git metadata
        if self.git.is_valid:
            metadata.update({
                "is_git": True,
                "branch": self.git.current_branch,
                "commit": self.git.current_commit,
                "remote_url": self.git.remote_url,
                "recent_commits": self.git.get_commit_history(limit=5),
            })
        else:
            metadata["is_git"] = False

        # File statistics
        metadata.update(self._get_file_statistics())

        # Package manifests
        metadata.update(self._detect_package_managers())

        # Documentation
        metadata.update(self._find_documentation())

        return metadata

    def _get_file_statistics(self) -> dict[str, Any]:
        """Get file count and size statistics."""
        stats = {
            "total_files": 0,
            "total_size_bytes": 0,
            "by_extension": {},
        }

        try:
            for file_path in self.repo_path.rglob("*"):
                if file_path.is_file():
                    stats["total_files"] += 1
                    stats["total_size_bytes"] += file_path.stat().st_size

                    ext = file_path.suffix.lower()
                    if ext:
                        stats["by_extension"][ext] = stats["by_extension"].get(ext, 0) + 1

        except Exception as e:
            logger.error(f"Error calculating file statistics: {e}")

        return stats

    def _detect_package_managers(self) -> dict[str, Any]:
        """Detect package managers and dependencies."""
        manifests = {}

        # Python
        if (self.repo_path / "requirements.txt").exists():
            manifests["python"] = {"type": "pip", "file": "requirements.txt"}
        if (self.repo_path / "setup.py").exists():
            manifests.setdefault("python", {})["type"] = "setuptools"
        if (self.repo_path / "pyproject.toml").exists():
            manifests.setdefault("python", {})["type"] = "poetry"
        if (self.repo_path / "Pipfile").exists():
            manifests.setdefault("python", {})["type"] = "pipenv"

        # Node.js
        if (self.repo_path / "package.json").exists():
            manifests["nodejs"] = {"type": "npm", "file": "package.json"}
        if (self.repo_path / "yarn.lock").exists():
            manifests.setdefault("nodejs", {})["type"] = "yarn"
        if (self.repo_path / "pnpm-lock.yaml").exists():
            manifests.setdefault("nodejs", {})["type"] = "pnpm"

        # Java
        if (self.repo_path / "pom.xml").exists():
            manifests["java"] = {"type": "maven", "file": "pom.xml"}
        if (self.repo_path / "build.gradle").exists():
            manifests.setdefault("java", {})["type"] = "gradle"

        # Rust
        if (self.repo_path / "Cargo.toml").exists():
            manifests["rust"] = {"type": "cargo", "file": "Cargo.toml"}

        # Go
        if (self.repo_path / "go.mod").exists():
            manifests["go"] = {"type": "go_modules", "file": "go.mod"}

        # PHP
        if (self.repo_path / "composer.json").exists():
            manifests["php"] = {"type": "composer", "file": "composer.json"}

        # Ruby
        if (self.repo_path / "Gemfile").exists():
            manifests["ruby"] = {"type": "bundler", "file": "Gemfile"}

        return {"package_managers": manifests}

    def _find_documentation(self) -> dict[str, Any]:
        """Find documentation files."""
        docs = {
            "readme": None,
            "changelog": None,
            "contributing": None,
            "license": None,
            "security": None,
        }

        # Common documentation files
        doc_patterns = {
            "readme": ["README.md", "README.rst", "README.txt", "README"],
            "changelog": ["CHANGELOG.md", "CHANGES.md", "HISTORY.md"],
            "contributing": ["CONTRIBUTING.md", "CONTRIBUTING.rst"],
            "license": ["LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"],
            "security": ["SECURITY.md", "SECURITY.rst"],
        }

        for doc_type, patterns in doc_patterns.items():
            for pattern in patterns:
                file_path = self.repo_path / pattern
                if file_path.exists():
                    docs[doc_type] = str(file_path)
                    break

        # Also check docs/ directory
        docs_dir = self.repo_path / "docs"
        if docs_dir.exists() and docs_dir.is_dir():
            docs["docs_directory"] = str(docs_dir)

        return {"documentation": docs}

    def save(self, output_path: Path) -> bool:
        """Save metadata to JSON file."""
        try:
            metadata = self.extract()
            output_path.parent.mkdir(parents=True, exist_ok=True)

            with open(output_path, "w") as f:
                json.dump(metadata, f, indent=2)

            return True
        except Exception as e:
            logger.error(f"Failed to save metadata: {e}")
            return False

    @staticmethod
    def load(metadata_path: Path) -> Optional[dict[str, Any]]:
        """Load metadata from JSON file."""
        try:
            with open(metadata_path) as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load metadata: {e}")
            return None