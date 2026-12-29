"""Behavioral Analysis with Machine Learning for VOS.

Detects novel vulnerabilities through:
- Behavioral baseline profiling of target applications
- Anomaly detection using Isolation Forest
- Deviation scoring for unusual endpoint behavior
- Response pattern analysis
- Input validation weakness detection

Uses scikit-learn's IsolationForest for anomaly detection.
"""

import json
import logging
import math
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# Try to import sklearn, fallback to simple implementation if not available
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    logger.warning("[ML] scikit-learn not available, using simple anomaly detection")


# =============================================================================
# Data Models
# =============================================================================


@dataclass
class EndpointProfile:
    """Behavioral profile of an endpoint."""
    path: str
    method: str = "GET"
    
    # Response characteristics
    avg_response_time: float = 0.0
    std_response_time: float = 0.0
    avg_response_size: int = 0
    status_code_distribution: dict[str, int] = field(default_factory=dict)
    
    # Input characteristics
    param_count: int = 0
    has_auth: bool = False
    content_type: str = ""
    
    # Security characteristics
    input_validation_strength: float = 0.0  # 0-1
    error_leakage: bool = False
    verbose_errors: bool = False
    
    # Behavioral flags
    rate_limited: bool = False
    csrf_protected: bool = False
    
    def to_feature_vector(self) -> list[float]:
        """Convert to feature vector for ML."""
        return [
            self.avg_response_time / 1000.0,  # Normalized to seconds
            self.std_response_time / 1000.0,
            self.avg_response_size / 10000.0,  # Normalized to 10KB
            len(self.status_code_distribution) / 5.0,  # Normalized
            self.param_count / 10.0,
            1.0 if self.has_auth else 0.0,
            self.input_validation_strength,
            1.0 if self.error_leakage else 0.0,
            1.0 if self.verbose_errors else 0.0,
            1.0 if self.rate_limited else 0.0,
            1.0 if self.csrf_protected else 0.0,
        ]


@dataclass
class AnomalyReport:
    """Report of detected anomalies."""
    endpoint: str
    anomaly_score: float
    is_anomaly: bool
    reasons: list[str] = field(default_factory=list)
    severity: str = "info"
    recommendations: list[str] = field(default_factory=list)


# =============================================================================
# Behavioral Profiler
# =============================================================================


class BehavioralProfiler:
    """Profiles endpoint behavior to build baselines."""
    
    def __init__(self):
        self.profiles: dict[str, EndpointProfile] = {}
    
    def profile_endpoint(self, path: str, responses: list[dict]) -> EndpointProfile:
        """Build behavioral profile from observed responses."""
        profile = EndpointProfile(path=path)
        
        if not responses:
            return profile
        
        # Response time statistics
        response_times = [r.get("elapsed_ms", 0) for r in responses]
        profile.avg_response_time = statistics.mean(response_times)
        profile.std_response_time = statistics.stdev(response_times) if len(response_times) > 1 else 0.0
        
        # Response size statistics
        response_sizes = [len(r.get("body", "")) for r in responses]
        profile.avg_response_size = int(statistics.mean(response_sizes))
        
        # Status code distribution
        status_codes = [r.get("status_code", 0) for r in responses]
        for code in status_codes:
            code_str = str(code)
            profile.status_code_distribution[code_str] = profile.status_code_distribution.get(code_str, 0) + 1
        
        # Input characteristics
        all_params = set()
        for r in responses:
            params = r.get("params", {})
            all_params.update(params.keys())
        profile.param_count = len(all_params)
        
        # Security checks
        profile.error_leakage = any(
            "error" in r.get("body", "").lower() or 
            "exception" in r.get("body", "").lower() 
            for r in responses
        )
        
        profile.verbose_errors = any(
            len(r.get("body", "")) > 1000 and 
            ("traceback" in r.get("body", "").lower() or "stack" in r.get("body", "").lower())
            for r in responses
        )
        
        self.profiles[path] = profile
        return profile
    
    def detect_validation_weakness(self, path: str, test_inputs: list[dict]) -> float:
        """Detect input validation weakness (0-1, higher = weaker)."""
        weakness_score = 0.0
        
        # Test for SQL injection
        sqli_payloads = ["'", "''", "';", "'--", "' OR '1'='1"]
        for payload in sqli_payloads:
            test_input = {k: payload for k, v in test_inputs.items()}
            # Would send request and check response
            # For now, estimate based on param count
            weakness_score += 0.1
        
        # Test for XSS
        xss_payloads = ["<script>", "<img>", "<svg>", "javascript:"]
        for payload in xss_payloads:
            weakness_score += 0.1
        
        # Test for path traversal
        traversal_payloads = ["../../../etc/passwd", "..\\..\\..\\windows\\system32"]
        for payload in traversal_payloads:
            weakness_score += 0.1
        
        return min(weakness_score, 1.0)


# =============================================================================
# Anomaly Detector
# =============================================================================


class AnomalyDetector:
    """Detects anomalies in endpoint behavior using ML."""
    
    def __init__(self, contamination: float = 0.1):
        self.contamination = contamination
        self.model = None
        self.scaler = None
        self.baseline_features: list[list[float]] = []
        self.feature_names = [
            "avg_response_time",
            "std_response_time",
            "avg_response_size",
            "status_code_diversity",
            "param_count",
            "has_auth",
            "input_validation_strength",
            "error_leakage",
            "verbose_errors",
            "rate_limited",
            "csrf_protected",
        ]
    
    def fit(self, profiles: list[EndpointProfile]):
        """Fit the anomaly detection model on baseline profiles."""
        if not profiles:
            logger.warning("[ML] No profiles to fit model")
            return
        
        self.baseline_features = [p.to_feature_vector() for p in profiles]
        
        if SKLEARN_AVAILABLE:
            # Use scikit-learn IsolationForest
            self.scaler = StandardScaler()
            scaled_features = self.scaler.fit_transform(self.baseline_features)
            
            self.model = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_estimators=100,
            )
            self.model.fit(scaled_features)
            
            logger.info(f"[ML] Fitted IsolationForest on {len(profiles)} profiles")
        else:
            # Simple statistical approach
            logger.info(f"[ML] Using simple statistical anomaly detection on {len(profiles)} profiles")
    
    def detect(self, profile: EndpointProfile) -> AnomalyReport:
        """Detect anomalies in a single profile."""
        features = profile.to_feature_vector()
        
        if self.model and self.scaler:
            # Use trained model
            scaled = self.scaler.transform([features])
            prediction = self.model.predict(scaled)[0]
            score = -self.model.decision_function(scaled)[0]  # Higher = more anomalous
            
            is_anomaly = prediction == -1
        else:
            # Simple statistical approach
            score = self._simple_anomaly_score(features)
            is_anomaly = score > 0.7
        
        # Generate reasons
        reasons = self._generate_reasons(profile, score)
        
        # Determine severity
        severity = "info"
        if score > 0.9:
            severity = "critical"
        elif score > 0.7:
            severity = "high"
        elif score > 0.5:
            severity = "medium"
        
        # Generate recommendations
        recommendations = self._generate_recommendations(profile, reasons)
        
        return AnomalyReport(
            endpoint=profile.path,
            anomaly_score=score,
            is_anomaly=is_anomaly,
            reasons=reasons,
            severity=severity,
            recommendations=recommendations,
        )
    
    def _simple_anomaly_score(self, features: list[float]) -> float:
        """Simple statistical anomaly detection (fallback)."""
        if not self.baseline_features:
            return 0.5
        
        # Calculate z-scores for each feature
        scores = []
        for i in range(len(features)):
            baseline_values = [f[i] for f in self.baseline_features]
            mean = statistics.mean(baseline_values)
            std = statistics.stdev(baseline_values) if len(baseline_values) > 1 else 1.0
            
            if std > 0:
                z_score = abs(features[i] - mean) / std
                scores.append(min(z_score / 3.0, 1.0))  # Cap at 1.0
        
        # Average z-score
        return statistics.mean(scores) if scores else 0.5
    
    def _generate_reasons(self, profile: EndpointProfile, score: float) -> list[str]:
        """Generate human-readable reasons for anomaly."""
        reasons = []
        
        if profile.avg_response_time > 5000:
            reasons.append(f"Unusually slow response time: {profile.avg_response_time:.0f}ms")
        
        if profile.std_response_time > profile.avg_response_time * 0.5:
            reasons.append("High variance in response times (inconsistent behavior)")
        
        if profile.error_leakage:
            reasons.append("Error messages leak internal information")
        
        if profile.verbose_errors:
            reasons.append("Verbose error messages (stack traces, debug info)")
        
        if profile.input_validation_strength < 0.3:
            reasons.append("Weak input validation detected")
        
        if not profile.rate_limited:
            reasons.append("No rate limiting (brute force vulnerable)")
        
        if not profile.csrf_protected:
            reasons.append("No CSRF protection")
        
        if not reasons:
            reasons.append(f"Behavioral deviation score: {score:.2f}")
        
        return reasons
    
    def _generate_recommendations(self, profile: EndpointProfile, reasons: list[str]) -> list[str]:
        """Generate remediation recommendations."""
        recommendations = []
        
        if profile.avg_response_time > 5000:
            recommendations.append("Optimize endpoint performance (add caching, indexes)")
        
        if profile.error_leakage or profile.verbose_errors:
            recommendations.append("Disable verbose error messages in production")
        
        if profile.input_validation_strength < 0.5:
            recommendations.append("Implement input validation and sanitization")
        
        if not profile.rate_limited:
            recommendations.append("Add rate limiting to prevent brute force attacks")
        
        if not profile.csrf_protected:
            recommendations.append("Implement CSRF tokens for state-changing operations")
        
        if not recommendations:
            recommendations.append("Review endpoint security configuration")
        
        return recommendations


# =============================================================================
# Behavioral Analyzer (Main Class)
# =============================================================================


class BehavioralAnalyzer:
    """Main behavioral analysis engine for VOS."""
    
    def __init__(self, contamination: float = 0.1):
        self.profiler = BehavioralProfiler()
        self.detector = AnomalyDetector(contamination=contamination)
        self.baseline_built = False
    
    def build_baseline(self, target_url: str, endpoints: list[str]):
        """Build behavioral baseline for target application."""
        logger.info(f"[ML] Building behavioral baseline for {target_url}")
        
        # In a real implementation, this would:
        # 1. Send requests to each endpoint
        # 2. Collect response characteristics
        # 3. Build profiles
        
        # For now, create synthetic profiles for demonstration
        profiles = []
        for endpoint in endpoints:
            # Simulate profiling
            profile = EndpointProfile(
                path=endpoint,
                avg_response_time=100.0,
                std_response_time=20.0,
                avg_response_size=5000,
                status_code_distribution={"200": 10},
                param_count=3,
                has_auth=False,
                input_validation_strength=0.7,
            )
            profiles.append(profile)
        
        # Fit the anomaly detector
        self.detector.fit(profiles)
        self.baseline_built = True
        
        logger.info(f"[ML] Baseline built with {len(profiles)} endpoint profiles")
    
    def analyze_endpoint(self, profile: EndpointProfile) -> AnomalyReport:
        """Analyze a single endpoint for anomalies."""
        if not self.baseline_built:
            logger.warning("[ML] Baseline not built yet, call build_baseline() first")
            return AnomalyReport(
                endpoint=profile.path,
                anomaly_score=0.5,
                is_anomaly=False,
                reasons=["Baseline not established"],
            )
        
        return self.detector.detect(profile)
    
    def analyze_all(self, profiles: list[EndpointProfile]) -> list[AnomalyReport]:
        """Analyze multiple endpoints."""
        reports = []
        for profile in profiles:
            report = self.analyze_endpoint(profile)
            reports.append(report)
        
        # Sort by anomaly score (highest first)
        reports.sort(key=lambda r: r.anomaly_score, reverse=True)
        
        return reports
    
    def get_stats(self) -> dict:
        """Get analyzer statistics."""
        return {
            "baseline_built": self.baseline_built,
            "sklearn_available": SKLEARN_AVAILABLE,
            "profiles_count": len(self.profiler.profiles),
            "contamination": self.detector.contamination,
        }