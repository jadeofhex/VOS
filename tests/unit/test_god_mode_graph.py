"""Graph-shape + zero-day selection tests (review-driven regression cover)."""

import unittest

from vos.god_mode import GodModeConfig, select_graph_kind
from vos.orchestrator.graph_orchestrator import (
    GraphOrchestrator,
    build_deep_scan,
    build_quick_scan,
    build_standard_engagement,
)


def _edges(orchestrator):
    return {(e.source, e.target) for e in orchestrator._edges}


class TestZeroDaySelection(unittest.TestCase):
    """The real selection function — CLI semantics preserved, console wins."""

    def test_cli_semantics_preserved(self):
        cfg = GodModeConfig()  # enable_zero_day=None
        self.assertIsNone(cfg.enable_zero_day)
        self.assertEqual(select_graph_kind("quick", cfg), "quick")
        self.assertEqual(select_graph_kind("standard", cfg), "standard")
        self.assertEqual(select_graph_kind("deep", cfg), "deep")

    def test_explicit_config_wins_both_directions(self):
        on = GodModeConfig(enable_zero_day=True)
        off = GodModeConfig(enable_zero_day=False)
        self.assertEqual(select_graph_kind("standard", on), "deep")
        self.assertEqual(select_graph_kind("deep", off), "standard")
        self.assertEqual(select_graph_kind("deep", on), "deep")
        self.assertEqual(select_graph_kind("quick", on), "quick")  # quick never deepens


class TestDeepScanGraphShapes(unittest.TestCase):
    def test_docker_graph_keeps_container_phases(self):
        o = GraphOrchestrator()
        build_deep_scan(o, "t", use_docker=True)
        for node in ("docker_launch", "dynamic_test", "validation",
                     "zeroday_synthesis", "fp_review", "reporting"):
            self.assertIn(node, o._nodes)
        edges = _edges(o)
        self.assertIn(("zeroday_synthesis", "docker_launch"), edges)
        self.assertIn(("validation", "fp_review"), edges)

    def test_no_docker_graph_skips_container_phases(self):
        o = GraphOrchestrator()
        build_deep_scan(o, "t", use_docker=False)
        for node in ("docker_launch", "dynamic_test", "validation"):
            self.assertNotIn(node, o._nodes)
        edges = _edges(o)
        self.assertIn(("zeroday_synthesis", "fp_review"), edges)
        self.assertIn(("fp_review", "reporting"), edges)

    def test_research_node_insertion_both_builders(self):
        o = GraphOrchestrator()
        build_deep_scan(o, "t", use_docker=True, use_research=True)
        self.assertIn("web_research", o._nodes)
        self.assertIn(("kb_matching", "web_research"), _edges(o))
        self.assertIn(("web_research", "exploit_dev"), _edges(o))

        o2 = GraphOrchestrator()
        build_standard_engagement(o2, "t", use_docker=False, use_research=True)
        self.assertIn("web_research", o2._nodes)
        self.assertIn(("kb_matching", "web_research"), _edges(o2))
        self.assertIn(("web_research", "exploit_dev"), _edges(o2))
        self.assertNotIn("docker_launch", o2._nodes)

    def test_standard_graph_unchanged_by_research_flag(self):
        o = GraphOrchestrator()
        build_standard_engagement(o, "t", use_docker=True, use_research=False)
        self.assertNotIn("web_research", o._nodes)
        self.assertIn(("kb_matching", "exploit_dev"), _edges(o))

    def test_quick_graph_is_static_plus_report(self):
        o = GraphOrchestrator()
        build_quick_scan(o)
        self.assertEqual(set(o._nodes), {"static_analysis", "reporting"})


class TestSelectionBuildsRealGraphs(unittest.TestCase):
    """End-to-end of the decision: select_graph_kind -> actual builder."""

    def _build(self, scan_type, **cfg_kwargs):
        cfg = GodModeConfig(**cfg_kwargs)
        kind = select_graph_kind(scan_type, cfg)
        o = GraphOrchestrator()
        if kind == "quick":
            build_quick_scan(o)
        elif kind == "deep":
            build_deep_scan(o, "t", use_docker=cfg.use_docker,
                            use_research=cfg.enable_research)
        else:
            build_standard_engagement(o, "t", cfg.use_docker,
                                      use_research=cfg.enable_research)
        return kind, o

    def test_cli_standard_no_docker_has_no_container_phases(self):
        kind, o = self._build("standard", use_docker=False)
        self.assertEqual(kind, "standard")
        self.assertNotIn("docker_launch", o._nodes)
        self.assertNotIn("zeroday_synthesis", o._nodes)

    def test_console_deep_zeroday_no_docker(self):
        # The exact scenario the review blocked: user picks Deep intensity,
        # answers zeroday=no, docker=no -> standard graph, no container launch.
        kind, o = self._build("deep", use_docker=False, enable_zero_day=False)
        self.assertEqual(kind, "standard")
        self.assertNotIn("docker_launch", o._nodes)

    def test_console_standard_zeroday_yes(self):
        kind, o = self._build("standard", use_docker=False, enable_zero_day=True)
        self.assertEqual(kind, "deep")
        self.assertIn("zeroday_synthesis", o._nodes)
        self.assertNotIn("docker_launch", o._nodes)  # docker=no respected


if __name__ == "__main__":
    unittest.main()
