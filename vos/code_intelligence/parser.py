"""Source code parser using Rust AST engine."""

import json
import logging
import subprocess
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class SourceParser:
    """Parses source code using the Rust AST engine."""

    def __init__(self, repo_path: Path):
        self.repo_path = Path(repo_path)
        self.rust_engine_path = self._find_rust_engine()

    def parse(self, file_path: Path, language: str) -> Optional[dict]:
        """Parse a source file."""
        if not self.rust_engine_path or not self.rust_engine_path.exists():
            logger.warning("Rust AST engine not available, using fallback parser")
            return self._fallback_parse(file_path, language)

        try:
            # Call Rust engine
            result = subprocess.run(
                [
                    str(self.rust_engine_path),
                    str(file_path),
                    language,
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.returncode == 0:
                return json.loads(result.stdout)
            else:
                logger.error(f"Rust parser error: {result.stderr}")
                return self._fallback_parse(file_path, language)

        except Exception as e:
            logger.error(f"Error calling Rust parser: {e}")
            return self._fallback_parse(file_path, language)

    def _find_rust_engine(self) -> Optional[Path]:
        """Find the compiled Rust engine."""
        # Check in analysis-core/rust/target/release
        release_path = self.repo_path / "analysis-core" / "rust" / "target" / "release" / "vos-analysis"

        if release_path.exists():
            return release_path

        # Check in current directory
        local_path = Path("analysis-core/rust/target/release/vos-analysis")
        if local_path.exists():
            return local_path

        return None

    def _fallback_parse(self, file_path: Path, language: str) -> Optional[dict]:
        """Fallback parser using Python's ast module (Python only)."""
        if language != "python":
            logger.warning(f"Fallback parser only supports Python, got {language}")
            return None

        try:
            import ast

            content = file_path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(content)

            entities = []
            imports = []

            # Extract functions and classes
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    entities.append({
                        "id": f"{file_path}:{node.name}",
                        "entity_type": "Function",
                        "name": node.name,
                        "start_line": node.lineno,
                        "end_line": node.end_lineno or node.lineno,
                        "parameters": [],
                    })
                elif isinstance(node, ast.ClassDef):
                    entities.append({
                        "id": f"{file_path}:{node.name}",
                        "entity_type": "Class",
                        "name": node.name,
                        "start_line": node.lineno,
                        "end_line": node.end_lineno or node.lineno,
                    })
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append({
                            "module": alias.name,
                            "names": [],
                        })
                elif isinstance(node, ast.ImportFrom):
                    imports.append({
                        "module": node.module or "",
                        "names": [alias.name for alias in node.names],
                    })

            return {
                "path": str(file_path),
                "language": language,
                "entities": entities,
                "imports": imports,
            }

        except Exception as e:
            logger.error(f"Fallback parser error: {e}")
            return None