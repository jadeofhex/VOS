"""Documentation parsing and analysis."""

import logging
import re
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class DocumentationParser:
    """Parses and analyzes repository documentation."""

    def __init__(self, repo_path: Path):
        self.repo_path = Path(repo_path)

    def parse_readme(self) -> Optional[dict[str, any]]:
        """Parse README file and extract structured information."""
        readme_path = self._find_readme()

        if not readme_path:
            return None

        try:
            content = readme_path.read_text(encoding="utf-8", errors="ignore")

            return {
                "path": str(readme_path),
                "title": self._extract_title(content),
                "description": self._extract_description(content),
                "installation": self._extract_section(content, ["install", "installation", "setup"]),
                "usage": self._extract_section(content, ["usage", "using", "examples"]),
                "requirements": self._extract_section(content, ["requirements", "prerequisites", "dependencies"]),
                "content": content,
            }

        except Exception as e:
            logger.error(f"Error parsing README: {e}")
            return None

    def _find_readme(self) -> Optional[Path]:
        """Find README file."""
        readme_patterns = [
            "README.md",
            "README.rst",
            "README.txt",
            "README",
            "readme.md",
            "Readme.md",
        ]

        for pattern in readme_patterns:
            readme_path = self.repo_path / pattern
            if readme_path.exists():
                return readme_path

        # Search in subdirectories
        try:
            for path in self.repo_path.rglob("README*"):
                if path.is_file() and path.suffix in [".md", ".rst", ".txt", ""]:
                    return path
        except Exception:
            pass

        return None

    def _extract_title(self, content: str) -> Optional[str]:
        """Extract title from markdown content."""
        # Look for first H1
        match = re.search(r"^#\s+(.+)$", content, re.MULTILINE)
        if match:
            return match.group(1).strip()

        # Look for first H2
        match = re.search(r"^##\s+(.+)$", content, re.MULTILINE)
        if match:
            return match.group(1).strip()

        return None

    def _extract_description(self, content: str) -> Optional[str]:
        """Extract description (first paragraph after title)."""
        lines = content.split("\n")

        # Skip title and empty lines
        description_lines = []
        found_title = False

        for line in lines:
            if line.startswith("#"):
                found_title = True
                continue

            if found_title and line.strip():
                description_lines.append(line.strip())

                # Stop at double newline (paragraph break)
                if not line.strip():
                    break

            if len(description_lines) >= 3:
                break

        return " ".join(description_lines) if description_lines else None

    def _extract_section(self, content: str, section_keywords: list[str]) -> Optional[str]:
        """Extract a section by keywords."""
        lines = content.split("\n")

        in_section = False
        section_lines = []
        section_level = None

        for i, line in enumerate(lines):
            # Check if this is a section header
            header_match = re.match(r"^(#{1,6})\s+(.+)$", line)

            if header_match:
                level = len(header_match.group(1))
                title = header_match.group(2).lower()

                # Check if this matches our keywords
                if any(keyword in title for keyword in section_keywords):
                    in_section = True
                    section_level = level
                    continue

                # If we're in a section and hit a higher or equal level header, stop
                if in_section and section_level and level <= section_level:
                    break

            elif in_section:
                section_lines.append(line)

        return "\n".join(section_lines).strip() if section_lines else None

    def extract_dependencies(self) -> dict[str, list[str]]:
        """Extract dependency information from documentation."""
        deps = {
            "runtime": [],
            "development": [],
            "optional": [],
        }

        readme = self.parse_readme()
        if not readme:
            return deps

        # Look for requirements section
        requirements = readme.get("requirements", "")
        if requirements:
            # Extract bullet points or list items
            lines = requirements.split("\n")
            for line in lines:
                line = line.strip()
                if line.startswith(("-", "*", "•")) or re.match(r"^\d+\.", line):
                    dep = re.sub(r"^[-*•]\s*", "", line)
                    dep = re.sub(r"^\d+\.\s*", "", dep)
                    deps["runtime"].append(dep)

        return deps

    def extract_installation_commands(self) -> list[str]:
        """Extract installation commands from documentation."""
        commands = []

        readme = self.parse_readme()
        if not readme:
            return commands

        installation = readme.get("installation", "")
        if not installation:
            return []

        # Look for code blocks
        code_blocks = re.findall(r"```[\w]*\n(.*?)```", installation, re.DOTALL)

        for block in code_blocks:
            lines = block.split("\n")
            for line in lines:
                line = line.strip()
                # Look for common install commands
                if line.startswith(("pip ", "npm ", "yarn ", "cargo ", "go ", "make ")):
                    commands.append(line)

        return commands