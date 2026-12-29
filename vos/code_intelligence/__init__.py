"""Source-code intelligence engine."""

from vos.code_intelligence.engine import CodeIntelligenceEngine
from vos.code_intelligence.parser import SourceParser
from vos.code_intelligence.symbols import SymbolResolver
from vos.code_intelligence.callgraph import CallGraphBuilder
from vos.code_intelligence.dataflow import DataFlowAnalyzer
from vos.code_intelligence.taint import TaintAnalyzer
from vos.code_intelligence.route_discovery import RouteDiscovery

__all__ = [
    "CodeIntelligenceEngine",
    "SourceParser",
    "SymbolResolver",
    "CallGraphBuilder",
    "DataFlowAnalyzer",
    "TaintAnalyzer",
    "RouteDiscovery",
]