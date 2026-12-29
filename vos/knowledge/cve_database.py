"""CVE Database Integration.

Provides access to the 454K CVE database for vulnerability research and exploit generation.
"""

import json
import re
import sqlite3
import logging
from pathlib import Path
from typing import Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class CVEEntry:
    """A CVE entry from the database."""
    cve_id: str
    description: str
    severity: str
    cvss_score: float
    published_date: str
    references: list[str]
    cwes: list[str]
    vendor: str
    product: str
    version: str


@dataclass
class ExploitEntry:
    """An exploit entry from the database."""
    exploit_id: str
    cve_id: str
    title: str
    exploit_type: str
    platform: str
    author: str
    date_published: str
    codes: list[str]
    descriptions: list[str]


class CVEDatabase:
    """Access to the 454K CVE database."""
    
    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "knowledge_base" / "output" / "vulnerability_kb.db"
        
        self.db_path = db_path
        if not db_path.exists():
            raise FileNotFoundError(f"CVE database not found at {db_path}")
        
        logger.info(f"CVE Database initialized: {db_path}")
    
    @staticmethod
    def _parse_list(value) -> list[str]:
        """Parse a JSON-encoded list (or comma-separated string) column."""
        if not value:
            return []
        if isinstance(value, (list, tuple)):
            return [str(v) for v in value]
        if isinstance(value, dict):
            return [str(v) for v in value.values()]
        text = str(value).strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(v) for v in parsed]
            if isinstance(parsed, dict):
                return [str(v) for v in parsed.values()]
            return [str(parsed)]
        except (ValueError, TypeError):
            return [part.strip() for part in text.split(",") if part.strip()]

    @staticmethod
    def _query_terms(query: str) -> list[str]:
        """Sanitize a query into searchable keyword terms."""
        terms = re.findall(r"[A-Za-z0-9_\-\.]{2,}", query or "")
        deduped: list[str] = []
        for term in terms:
            if term.lower() not in [t.lower() for t in deduped]:
                deduped.append(term)
        return deduped[:8]

    _CVE_COLUMNS = (
        'cve_id, description, severity, cvss_v3_score, published, '
        'cwes, vendors, products, versions, "references"'
    )

    @classmethod
    def _row_to_cve(cls, row) -> CVEEntry:
        cwes = cls._parse_list(row[5])
        vendors = cls._parse_list(row[6])
        products = cls._parse_list(row[7])
        versions = cls._parse_list(row[8])
        return CVEEntry(
            cve_id=row[0],
            description=row[1] or "",
            severity=row[2] or "UNKNOWN",
            cvss_score=row[3] or 0.0,
            published_date=row[4] or "",
            references=cls._parse_list(row[9]),
            cwes=cwes,
            vendor=vendors[0] if vendors else "",
            product=products[0] if products else "",
            version=versions[0] if versions else "",
        )

    _EXPLOIT_COLUMNS = "edb_id, cves, title, type, platform, code, file_path"

    @staticmethod
    def _row_to_exploit(row) -> ExploitEntry:
        cves = CVEDatabase._parse_list(row[1])
        return ExploitEntry(
            exploit_id=str(row[0]),
            cve_id=cves[0] if cves else (row[1] or ""),
            title=row[2] or "",
            exploit_type=row[3] or "",
            platform=row[4] or "",
            author="",
            date_published="",
            codes=[row[5]] if row[5] else [],
            descriptions=[row[6]] if row[6] else [],
        )

    def search_cves(self, query: str, limit: int = 10) -> list[CVEEntry]:
        """Search CVEs by keyword."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.cursor()
            terms = self._query_terms(query)
            if not terms:
                return []

            # The shipped FTS5 index is stale (returns 0 rows), so query the
            # source table directly with a multi-term LIKE match.
            where_parts = []
            params: list = []
            for term in terms:
                where_parts.append(
                    "(lower(description) LIKE ? OR lower(vulnerability_type) LIKE ? "
                    "OR lower(categories) LIKE ?)"
                )
                like = f"%{term.lower()}%"
                params.extend([like, like, like])
            params.append(limit)

            cursor.execute(
                f"SELECT {self._CVE_COLUMNS} FROM cve_entries "
                f"WHERE {' AND '.join(where_parts)} "
                f"ORDER BY exploit_available DESC, cvss_v3_score DESC LIMIT ?",
                params,
            )
            return [self._row_to_cve(row) for row in cursor.fetchall()]
        finally:
            conn.close()

    def get_cve(self, cve_id: str) -> Optional[CVEEntry]:
        """Get a specific CVE by ID."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT {self._CVE_COLUMNS} FROM cve_entries WHERE cve_id = ?",
                (cve_id,),
            )
            row = cursor.fetchone()
            return self._row_to_cve(row) if row else None
        finally:
            conn.close()

    def get_exploits_for_cve(self, cve_id: str) -> list[ExploitEntry]:
        """Get exploits for a specific CVE."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT e.edb_id, e.cves, e.title, e.type, e.platform, e.code, e.file_path
                FROM exploit_entries e
                JOIN cve_exploit_map m ON e.edb_id = m.edb_id
                WHERE m.cve_id = ?
                """,
                (cve_id,),
            )
            return [self._row_to_exploit(row) for row in cursor.fetchall()]
        finally:
            conn.close()

    def search_exploits(self, query: str, limit: int = 10) -> list[ExploitEntry]:
        """Search exploits by keyword."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.cursor()
            terms = self._query_terms(query)
            if not terms:
                return []
            where_parts = []
            params: list = []
            for term in terms:
                where_parts.append(
                    "(lower(title) LIKE ? OR lower(type) LIKE ? OR lower(platform) LIKE ? "
                    "OR lower(cves) LIKE ?)"
                )
                like = f"%{term.lower()}%"
                params.extend([like, like, like, like])
            params.append(limit)
            cursor.execute(
                f"SELECT {self._EXPLOIT_COLUMNS} FROM exploit_entries "
                f"WHERE {' AND '.join(where_parts)} LIMIT ?",
                params,
            )
            rows = cursor.fetchall()
            if not rows and len(terms) > 1:
                # Fall back to OR matching when the strict AND query has no hits
                or_parts = []
                or_params: list = []
                for term in terms:
                    or_parts.append(
                        "(lower(title) LIKE ? OR lower(type) LIKE ? OR lower(platform) LIKE ? "
                        "OR lower(cves) LIKE ?)"
                    )
                    like = f"%{term.lower()}%"
                    or_params.extend([like, like, like, like])
                or_params.append(limit)
                cursor.execute(
                    f"SELECT {self._EXPLOIT_COLUMNS} FROM exploit_entries "
                    f"WHERE {' OR '.join(or_parts)} LIMIT ?",
                    or_params,
                )
                rows = cursor.fetchall()
            return [self._row_to_exploit(row) for row in rows]
        finally:
            conn.close()
    
    def get_statistics(self) -> dict:
        """Get database statistics."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        
        stats = {}
        
        cursor.execute("SELECT COUNT(*) FROM cve_entries")
        stats['total_cves'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM exploit_entries")
        stats['total_exploits'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM cwe_entries")
        stats['total_cwes'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM cve_exploit_map")
        stats['cve_exploit_mappings'] = cursor.fetchone()[0]
        
        conn.close()
        return stats