"""Call graph construction."""

import logging
from typing import Optional

logger = logging.getLogger(__name__)


class CallGraphBuilder:
    """Builds interprocedural call graphs."""

    def build(self, parsed_file: dict, symbols: dict) -> dict:
        """Build call graph for a parsed file."""
        callgraph = {
            "nodes": [],
            "edges": [],
        }

        entities = parsed_file.get("entities", [])
        file_path = parsed_file.get("path", "")

        # Add function nodes
        for entity in entities:
            if entity.get("entity_type") in ["Function", "Method"]:
                callgraph["nodes"].append({
                    "id": entity.get("id"),
                    "name": entity.get("name"),
                    "type": entity.get("entity_type"),
                    "file": file_path,
                })

        # Extract call edges from entities
        # This is a simplified version - real implementation would analyze AST
        for entity in entities:
            if entity.get("entity_type") in ["Function", "Method"]:
                caller_id = entity.get("id")

                # For now, we'll create some sample edges
                # Real implementation would parse the function body and extract calls
                # This would require deeper AST analysis

                # Example: if we had call information, we'd add:
                # callgraph["edges"].append({
                #     "caller": caller_id,
                #     "callee": callee_id,
                #     "type": "direct",
                # })

        # Track imports as potential call targets
        imports = parsed_file.get("imports", [])

        for import_stmt in imports:
            module = import_stmt.get("module", "")
            names = import_stmt.get("names", [])

            # Track imported functions as potential callees
            for name in names:
                callgraph["edges"].append({
                    "caller": None,  # Will be resolved when we know context
                    "callee": f"{module}.{name}",
                    "type": "import",
                })

        return callgraph

    def extract_calls_from_entity(self, entity: dict, parsed_file: dict) -> list[dict]:
        """Extract function calls from an entity (function/method).
        
        This would analyze the entity's body to find function calls.
        For now, this is a placeholder for future enhancement.
        """
        calls = []
        
        # Future implementation would:
        # 1. Get the entity's source code or AST
        # 2. Parse for function call expressions
        # 3. Resolve call targets
        # 4. Return list of calls
        
        return calls

    def find_callers(self, function_id: str, callgraph: dict) -> list[str]:
        """Find all callers of a function."""
        callers = []

        for edge in callgraph.get("edges", []):
            if edge.get("callee") == function_id:
                callers.append(edge.get("caller"))

        return callers

    def find_callees(self, function_id: str, callgraph: dict) -> list[str]:
        """Find all functions called by a function."""
        callees = []

        for edge in callgraph.get("edges", []):
            if edge.get("caller") == function_id:
                callees.append(edge.get("callee"))

        return callees