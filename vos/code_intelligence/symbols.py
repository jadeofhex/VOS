"""Symbol resolution."""

import logging
from typing import Optional

logger = logging.getLogger(__name__)


class SymbolResolver:
    """Resolves symbols and references in code."""

    def resolve(self, parsed_file: dict) -> dict:
        """Resolve symbols in a parsed file."""
        symbols = {
            "definitions": {},
            "references": [],
            "imports": [],
        }

        entities = parsed_file.get("entities", [])
        imports = parsed_file.get("imports", [])

        # Index definitions
        for entity in entities:
            entity_id = entity.get("id")
            if entity_id:
                symbols["definitions"][entity_id] = entity

        # Track imports
        for import_stmt in imports:
            symbols["imports"].append(import_stmt)

        return symbols

    def resolve_reference(
        self,
        name: str,
        current_file: str,
        all_files: dict[str, dict],
    ) -> Optional[dict]:
        """Resolve a reference to its definition."""
        # Try to find in current file
        for file_id, file_data in all_files.items():
            definitions = file_data.get("symbols", {}).get("definitions", {})

            for entity_id, entity in definitions.items():
                if entity.get("name") == name:
                    return entity

        return None