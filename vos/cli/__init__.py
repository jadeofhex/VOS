"""
VOS CLI System

Interactive CLI with commands:
- /target - Start new target testing
- /reports - View previous reports
- /sessions - Resume previous sessions
"""

from .interactive import VOSCLI, create_cli

__all__ = ["VOSCLI", "create_cli"]