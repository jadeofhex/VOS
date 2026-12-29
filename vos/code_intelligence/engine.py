"""Main code intelligence engine."""

import logging
from pathlib import Path
from typing import Optional

from vos.code_intelligence.parser import SourceParser
from vos.code_intelligence.symbols import SymbolResolver
from vos.code_intelligence.callgraph import CallGraphBuilder
from vos.code_intelligence.dataflow import DataFlowAnalyzer

logger = logging.getLogger(__name__)


class CodeIntelligenceEngine:
    """Main engine for source-code analysis."""

    def __init__(self, repo_path: Path):
        self.repo_path = Path(repo_path)
        self.parser = SourceParser(repo_path)
        self.symbol_resolver = SymbolResolver()
        self.callgraph_builder = CallGraphBuilder()
        self.dataflow_analyzer = DataFlowAnalyzer()

    def analyze_file(self, file_path: Path) -> dict:
        """Analyze a single source file."""
        language = self._detect_language(file_path)

        if not language:
            logger.warning(f"Could not detect language for {file_path}")
            return {}

        # Parse the file
        parsed = self.parser.parse(file_path, language)

        if not parsed:
            logger.error(f"Failed to parse {file_path}")
            return {}

        # Resolve symbols
        symbols = self.symbol_resolver.resolve(parsed)

        # Build call graph
        callgraph = self.callgraph_builder.build(parsed, symbols)

        # Analyze data flow
        dataflow = self.dataflow_analyzer.analyze(parsed, symbols)

        return {
            "file": str(file_path),
            "language": language,
            "parsed": parsed,
            "symbols": symbols,
            "callgraph": callgraph,
            "dataflow": dataflow,
        }

    def analyze_repository(self, max_files: Optional[int] = None) -> dict:
        """Analyze entire repository."""
        results = {
            "files": [],
            "summary": {
                "total_files": 0,
                "by_language": {},
                "total_functions": 0,
                "total_classes": 0,
            }
        }

        # Find all source files
        source_files = self._find_source_files()

        if max_files:
            source_files = source_files[:max_files]

        # Analyze each file
        for file_path in source_files:
            try:
                file_result = self.analyze_file(file_path)

                if file_result:
                    results["files"].append(file_result)
                    results["summary"]["total_files"] += 1

                    # Update language stats
                    lang = file_result.get("language")
                    if lang:
                        results["summary"]["by_language"][lang] = \
                            results["summary"]["by_language"].get(lang, 0) + 1

                    # Count entities
                    parsed = file_result.get("parsed", {})
                    entities = parsed.get("entities", [])

                    for entity in entities:
                        entity_type = entity.get("entity_type")
                        if entity_type == "Function":
                            results["summary"]["total_functions"] += 1
                        elif entity_type == "Class":
                            results["summary"]["total_classes"] += 1

            except Exception as e:
                logger.error(f"Error analyzing {file_path}: {e}")

        logger.info(
            f"Analyzed {results['summary']['total_files']} files, "
            f"found {results['summary']['total_functions']} functions, "
            f"{results['summary']['total_classes']} classes"
        )

        return results

    def _detect_language(self, file_path: Path) -> Optional[str]:
        """Detect programming language of a file."""
        ext_map = {
            ".py": "python",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
        }

        return ext_map.get(file_path.suffix.lower())

    def _find_source_files(self) -> list[Path]:
        """Find all source files in repository."""
        source_files = []

        # Common source extensions
        extensions = {".py", ".js", ".jsx", ".ts", ".tsx"}

        # Directories to skip
        skip_dirs = {
            ".git", "node_modules", "__pycache__", ".venv", "venv",
            "dist", "build", ".pytest_cache", ".mypy_cache", "target"
        }

        try:
            for file_path in self.repo_path.rglob("*"):
                if not file_path.is_file():
                    continue

                # Skip excluded directories
                if any(part in skip_dirs for part in file_path.parts):
                    continue

                # Check extension
                if file_path.suffix.lower() in extensions:
                    source_files.append(file_path)

        except Exception as e:
            logger.error(f"Error finding source files: {e}")

        return source_files