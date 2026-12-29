"""Security pattern detection."""

import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)


class SecurityPatternDetector:
    """Detects security-sensitive patterns in code."""

    # Dangerous function patterns
    DANGEROUS_FUNCTIONS = {
        "eval": {
            "severity": "critical",
            "category": "code_injection",
            "description": "Arbitrary code execution",
        },
        "exec": {
            "severity": "critical",
            "category": "code_injection",
            "description": "Arbitrary code execution",
        },
        "os.system": {
            "severity": "high",
            "category": "command_injection",
            "description": "Shell command execution",
        },
        "subprocess.call": {
            "severity": "medium",
            "category": "command_injection",
            "description": "Subprocess execution",
        },
        "pickle.loads": {
            "severity": "high",
            "category": "deserialization",
            "description": "Unsafe deserialization",
        },
        "yaml.load": {
            "severity": "high",
            "category": "deserialization",
            "description": "Unsafe YAML parsing",
        },
    }

    # Security control patterns
    SECURITY_CONTROLS = {
        "authentication": [
            "login_required",
            "@login_required",
            "auth_required",
            "permission_required",
        ],
        "authorization": [
            "permission_required",
            "has_permission",
            "check_permission",
            "authorize",
        ],
        "input_validation": [
            "validate",
            "sanitize",
            "escape",
            " bleach.clean",
        ],
        "csrf_protection": [
            "csrf_protect",
            "@csrf.exempt",
            "CSRFProtect",
        ],
    }

    def detect_patterns(self, content: str, file_path: str) -> list[dict]:
        """Detect security patterns in source code."""
        patterns = []

        # Detect dangerous functions
        for func, info in self.DANGEROUS_FUNCTIONS.items():
            # Simple regex pattern
            pattern = re.escape(func) + r"\s*\("
            matches = re.finditer(pattern, content)

            for match in matches:
                line_num = content[:match.start()].count('\n') + 1

                patterns.append({
                    "type": "dangerous_function",
                    "function": func,
                    "severity": info["severity"],
                    "category": info["category"],
                    "description": info["description"],
                    "file": file_path,
                    "line": line_num,
                })

        # Detect security controls
        for control_type, controls in self.SECURITY_CONTROLS.items():
            for control in controls:
                if control in content:
                    patterns.append({
                        "type": "security_control",
                        "control": control,
                        "control_type": control_type,
                        "file": file_path,
                    })

        return patterns

    def assess_risk(self, patterns: list[dict]) -> dict:
        """Assess overall risk based on detected patterns."""
        risk = {
            "level": "low",
            "score": 0,
            "concerns": [],
            "controls": [],
        }

        severity_scores = {
            "critical": 10,
            "high": 7,
            "medium": 4,
            "low": 1,
        }

        for pattern in patterns:
            if pattern["type"] == "dangerous_function":
                severity = pattern.get("severity", "low")
                score = severity_scores.get(severity, 1)
                risk["score"] += score

                risk["concerns"].append({
                    "function": pattern.get("function"),
                    "severity": severity,
                    "category": pattern.get("category"),
                })

            elif pattern["type"] == "security_control":
                risk["controls"].append({
                    "control": pattern.get("control"),
                    "type": pattern.get("control_type"),
                })

        # Determine risk level
        if risk["score"] >= 20:
            risk["level"] = "critical"
        elif risk["score"] >= 10:
            risk["level"] = "high"
        elif risk["score"] >= 5:
            risk["level"] = "medium"
        else:
            risk["level"] = "low"

        return risk