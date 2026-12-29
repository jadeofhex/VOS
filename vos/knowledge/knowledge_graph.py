"""Knowledge Graph with Reasoning for VOS.

Builds a graph from the 454K+ CVE database and enables:
- Attack path discovery between vulnerabilities
- Vulnerability chain suggestions
- Relationship reasoning (CVE → CWE → Exploit → Product)
- Graph-based exploit synthesis
- Impact propagation analysis

Uses SQLite as the backend (no external graph DB required) with
in-memory graph algorithms for fast queries.
"""

import json
import logging
import sqlite3
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


# =============================================================================
# Graph Data Model
# =============================================================================


@dataclass
class GraphNode:
    """A node in the knowledge graph."""
    id: str
    node_type: str  # "CVE", "CWE", "EXPLOIT", "PRODUCT", "VULN_TYPE"
    label: str
    properties: dict = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "type": self.node_type,
            "label": self.label,
            "properties": self.properties,
        }


@dataclass
class GraphEdge:
    """An edge (relationship) in the knowledge graph."""
    source: str
    target: str
    relationship: str  # "HAS_WEAKNESS", "HAS_EXPLOIT", "AFFECTS", "SIMILAR_TO", "CHAINS_TO"
    weight: float = 1.0
    properties: dict = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "target": self.target,
            "relationship": self.relationship,
            "weight": self.weight,
        }


@dataclass
class AttackPath:
    """A discovered attack path between vulnerabilities."""
    path: list[GraphNode]
    total_severity: float
    chain_feasibility: float  # 0-1
    description: str
    steps: list[str] = field(default_factory=list)


# =============================================================================
# Knowledge Graph Builder
# =============================================================================


class KnowledgeGraph:
    """Knowledge graph built from CVE database with reasoning capabilities."""
    
    def __init__(self, kb_path: str):
        self.kb_path = Path(kb_path)
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self.adjacency: dict[str, list[GraphEdge]] = defaultdict(list)
        self._built = False
    
    def build(self, max_cves: int = 50000):
        """Build the knowledge graph from the CVE database.
        
        Args:
            max_cves: Maximum CVEs to process (for memory efficiency)
        """
        logger.info(f"[KG] Building knowledge graph from {self.kb_path}")
        
        if not self.kb_path.exists():
            logger.error(f"[KG] Database not found: {self.kb_path}")
            return
        
        conn = sqlite3.connect(str(self.kb_path))
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # 1. Build CWE nodes
        cursor.execute("SELECT cwe_id, name, description FROM cwe_entries LIMIT 1000")
        cwe_count = 0
        for row in cursor.fetchall():
            node = GraphNode(
                id=row["cwe_id"],
                node_type="CWE",
                label=row["name"],
                properties={"description": row["description"][:200]},
            )
            self.nodes[node.id] = node
            cwe_count += 1
        
        logger.info(f"[KG] Added {cwe_count} CWE nodes")
        
        # 2. Build CVE nodes (limited for memory)
        cursor.execute("""
            SELECT cve_id, description, severity, vulnerability_type, 
                   cvss_v3_score, cwes, published, exploit_available
            FROM cve_entries
            WHERE exploit_available = 1 OR cvss_v3_score >= 7.0
            LIMIT ?
        """, (max_cves,))
        
        cve_count = 0
        for row in cursor.fetchall():
            node = GraphNode(
                id=row["cve_id"],
                node_type="CVE",
                label=row["vulnerability_type"] or "Unknown",
                properties={
                    "severity": row["severity"],
                    "cvss": row["cvss_v3_score"] or 0.0,
                    "description": row["description"][:200],
                    "published": row["published"],
                },
            )
            self.nodes[node.id] = node
            
            # Link CVE to CWEs
            cwes = json.loads(row["cwes"] or "[]")
            for cwe_id in cwes:
                if cwe_id in self.nodes:
                    self.edges.append(GraphEdge(
                        source=row["cve_id"],
                        target=cwe_id,
                        relationship="HAS_WEAKNESS",
                        weight=1.0,
                    ))
            
            cve_count += 1
        
        logger.info(f"[KG] Added {cve_count} CVE nodes")
        
        # 3. Build exploit nodes
        cursor.execute("""
            SELECT edb_id, title, platform, type, cves
            FROM exploit_entries
            LIMIT 10000
        """)
        
        exploit_count = 0
        for row in cursor.fetchall():
            node = GraphNode(
                id=f"EDB-{row['edb_id']}",
                node_type="EXPLOIT",
                label=row["title"],
                properties={
                    "platform": row["platform"],
                    "type": row["type"],
                },
            )
            self.nodes[node.id] = node
            
            # Link exploit to CVEs
            cves = json.loads(row["cves"] or "[]")
            for cve_id in cves:
                if cve_id in self.nodes:
                    self.edges.append(GraphEdge(
                        source=cve_id,
                        target=node.id,
                        relationship="HAS_EXPLOIT",
                        weight=1.0,
                    ))
            
            exploit_count += 1
        
        logger.info(f"[KG] Added {exploit_count} exploit nodes")
        
        # 4. Build vulnerability type nodes
        cursor.execute("""
            SELECT DISTINCT vulnerability_type, COUNT(*) as cnt
            FROM cve_entries
            GROUP BY vulnerability_type
            HAVING cnt > 10
        """)
        
        for row in cursor.fetchall():
            vuln_type = row["vulnerability_type"]
            if not vuln_type:
                continue
            
            node = GraphNode(
                id=f"VT-{vuln_type}",
                node_type="VULN_TYPE",
                label=vuln_type,
                properties={"count": row["cnt"]},
            )
            self.nodes[node.id] = node
            
            # Link CVEs to vuln types
            cursor2 = conn.cursor()
            cursor2.execute("""
                SELECT cve_id FROM cve_entries
                WHERE vulnerability_type = ?
                LIMIT 100
            """, (vuln_type,))
            
            for cve_row in cursor2.fetchall():
                if cve_row["cve_id"] in self.nodes:
                    self.edges.append(GraphEdge(
                        source=cve_row["cve_id"],
                        target=node.id,
                        relationship="IS_TYPE_OF",
                        weight=1.0,
                    ))
        
        # 5. Build adjacency list
        for edge in self.edges:
            self.adjacency[edge.source].append(edge)
            self.adjacency[edge.target].append(edge)  # Bidirectional
        
        conn.close()
        
        self._built = True
        logger.info(
            f"[KG] Graph built: {len(self.nodes)} nodes, {len(self.edges)} edges"
        )
    
    # =========================================================================
    # Graph Algorithms
    # =========================================================================
    
    def find_attack_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 5,
    ) -> list[AttackPath]:
        """Find attack paths between two vulnerabilities using BFS."""
        if not self._built:
            return []
        
        paths = []
        queue = deque([(source_id, [source_id], 0.0)])
        visited = {source_id}
        
        while queue:
            current, path, severity = queue.popleft()
            
            if current == target_id and len(path) > 1:
                # Found a path
                path_nodes = [self.nodes[nid] for nid in path if nid in self.nodes]
                paths.append(AttackPath(
                    path=path_nodes,
                    total_severity=severity,
                    chain_feasibility=self._calculate_feasibility(path_nodes),
                    description=self._describe_path(path_nodes),
                    steps=self._generate_steps(path_nodes),
                ))
                continue
            
            if len(path) >= max_depth:
                continue
            
            # Explore neighbors
            for edge in self.adjacency.get(current, []):
                neighbor = edge.target if edge.source == current else edge.source
                if neighbor in visited:
                    continue
                
                visited.add(neighbor)
                
                # Accumulate severity
                node = self.nodes.get(neighbor)
                node_severity = 0.0
                if node and node.node_type == "CVE":
                    node_severity = node.properties.get("cvss", 0.0) / 10.0
                
                queue.append((neighbor, path + [neighbor], severity + node_severity))
        
        return paths[:10]  # Return top 10 paths
    
    def suggest_chains(self, vuln_id: str, max_chains: int = 5) -> list[AttackPath]:
        """Suggest attack chains starting from a vulnerability."""
        if not self._built:
            return []
        
        chains = []
        
        # Find all CVEs with same CWE (same weakness type)
        cwe_ids = set()
        for edge in self.adjacency.get(vuln_id, []):
            if edge.relationship == "HAS_WEAKNESS":
                cwe_ids.add(edge.target)
        
        # Find CVEs that can chain to this one
        for cwe_id in cwe_ids:
            paths = self.find_attack_paths(
                source_id=vuln_id,
                target_id=cwe_id,
                max_depth=3,
            )
            chains.extend(paths)
        
        # Sort by feasibility and severity
        chains.sort(key=lambda p: (p.chain_feasibility, p.total_severity), reverse=True)
        
        return chains[:max_chains]
    
    def find_similar_cves(self, cve_id: str, limit: int = 10) -> list[GraphNode]:
        """Find CVEs similar to the given CVE."""
        if not self._built or cve_id not in self.nodes:
            return []
        
        source_node = self.nodes[cve_id]
        similar = []
        
        # Find CVEs with same CWE
        cwe_ids = set()
        for edge in self.adjacency.get(cve_id, []):
            if edge.relationship == "HAS_WEAKNESS":
                cwe_ids.add(edge.target)
        
        for node_id, node in self.nodes.items():
            if node.node_type != "CVE" or node_id == cve_id:
                continue
            
            # Check if shares any CWE
            node_cwes = set()
            for edge in self.adjacency.get(node_id, []):
                if edge.relationship == "HAS_WEAKNESS":
                    node_cwes.add(edge.target)
            
            if cwe_ids & node_cwes:
                similar.append(node)
        
        return similar[:limit]
    
    def get_exploit_for_cve(self, cve_id: str) -> list[GraphNode]:
        """Get all exploits for a CVE."""
        if not self._built:
            return []
        
        exploits = []
        for edge in self.adjacency.get(cve_id, []):
            if edge.relationship == "HAS_EXPLOIT":
                exploit_node = self.nodes.get(edge.target)
                if exploit_node:
                    exploits.append(exploit_node)
        
        return exploits
    
    def get_cwe_description(self, cwe_id: str) -> str:
        """Get description for a CWE."""
        node = self.nodes.get(cwe_id)
        if node and node.node_type == "CWE":
            return node.properties.get("description", "")
        return ""
    
    # =========================================================================
    # Helper Methods
    # =========================================================================
    
    def _calculate_feasibility(self, path: list[GraphNode]) -> float:
        """Calculate chain feasibility (0-1)."""
        if not path:
            return 0.0
        
        # Base feasibility
        feasibility = 0.5
        
        # Bonus for exploits available
        has_exploits = any(n.node_type == "EXPLOIT" for n in path)
        if has_exploits:
            feasibility += 0.3
        
        # Penalty for long chains
        if len(path) > 3:
            feasibility -= 0.1 * (len(path) - 3)
        
        # Bonus for high severity
        avg_severity = sum(
            n.properties.get("cvss", 0.0) for n in path if n.node_type == "CVE"
        ) / max(len([n for n in path if n.node_type == "CVE"]), 1)
        
        feasibility += avg_severity / 20.0
        
        return max(0.0, min(1.0, feasibility))
    
    def _describe_path(self, path: list[GraphNode]) -> str:
        """Generate human-readable description of attack path."""
        if not path:
            return "Empty path"
        
        vuln_types = [n.label for n in path if n.node_type in ("CVE", "VULN_TYPE")]
        return " → ".join(vuln_types[:5])
    
    def _generate_steps(self, path: list[GraphNode]) -> list[str]:
        """Generate exploitation steps for the path."""
        steps = []
        for i, node in enumerate(path, 1):
            if node.node_type == "CVE":
                steps.append(f"Step {i}: Exploit {node.id} ({node.label})")
            elif node.node_type == "EXPLOIT":
                steps.append(f"Step {i}: Use exploit {node.id}")
            elif node.node_type == "CWE":
                steps.append(f"Step {i}: Leverage weakness {node.label}")
        
        return steps
    
    # =========================================================================
    # Statistics
    # =========================================================================
    
    def get_stats(self) -> dict:
        """Get graph statistics."""
        node_types = defaultdict(int)
        for node in self.nodes.values():
            node_types[node.node_type] += 1
        
        edge_types = defaultdict(int)
        for edge in self.edges:
            edge_types[edge.relationship] += 1
        
        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "node_types": dict(node_types),
            "edge_types": dict(edge_types),
            "built": self._built,
        }