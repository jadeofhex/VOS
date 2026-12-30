"""Console command surface + guided-setup flow tests."""

import unittest
from pathlib import Path
from unittest import mock

from vos.console.console import VOSConsole


class TestConsoleCommands(unittest.TestCase):
    def test_slash_and_bare_equivalence(self):
        for cmd in ("/help", "help"):
            c = VOSConsole()
            with mock.patch.object(c, "show_help") as show_help:
                c.process_command(cmd)
                show_help.assert_called_once()

    def test_exit_stops_loop(self):
        c = VOSConsole()
        c.running = True
        c.process_command("/exit")
        self.assertFalse(c.running)
        c2 = VOSConsole()
        c2.running = True
        c2.process_command("quit")
        self.assertFalse(c2.running)

    def test_unknown_command_does_not_raise(self):
        c = VOSConsole()
        c.process_command("/definitely_not_a_command_xyz")

    def test_set_option(self):
        c = VOSConsole()
        c.process_command("/set scan_type deep")
        self.assertEqual(c.config["scan_type"], "deep")

    def test_scan_without_target_does_not_raise(self):
        c = VOSConsole()
        c.process_command("/scan")
        self.assertIsNone(c.target)

    def test_scan_type_argument(self):
        c = VOSConsole()
        with mock.patch.object(c, "start_engagement") as start:
            c.process_command("/scan quick")
        self.assertEqual(c.config["scan_type"], "quick")
        start.assert_called_once()


class TestGuidedSetup(unittest.TestCase):
    def _console(self):
        c = VOSConsole()
        c.target = Path("/tmp")
        c.target_name = "tmp"
        return c

    def test_intensity_one_quick_then_auto_start(self):
        c = self._console()
        confirms = [False, False, False, True]  # docker, zeroday, research, start?
        with mock.patch("vos.console.console.IntPrompt.ask", return_value=1), \
             mock.patch("vos.console.console.Confirm.ask", side_effect=confirms), \
             mock.patch.object(c, "start_engagement") as start:
            c.guided_setup()
        self.assertEqual(c.config["scan_type"], "quick")
        self.assertFalse(c.config["use_docker"])
        start.assert_called_once()

    def test_intensity_three_deep_defaults_options_on(self):
        c = self._console()
        confirms = [True, True, True, False]  # all on, but cancel start
        with mock.patch("vos.console.console.IntPrompt.ask", return_value=3), \
             mock.patch("vos.console.console.Confirm.ask", side_effect=confirms), \
             mock.patch.object(c, "start_engagement") as start:
            c.guided_setup()
        self.assertEqual(c.config["scan_type"], "deep")
        self.assertTrue(c.config["zeroday"])
        self.assertTrue(c.config["research"])
        start.assert_not_called()

    def test_out_of_range_intensity_falls_back(self):
        c = self._console()
        confirms = [False, False, False, False]
        with mock.patch("vos.console.console.IntPrompt.ask", return_value=9), \
             mock.patch("vos.console.console.Confirm.ask", side_effect=confirms):
            c.guided_setup()
        self.assertEqual(c.config["scan_type"], "standard")


class TestTargetResolution(unittest.TestCase):
    def test_local_path_sets_target_and_runs_setup(self):
        c = VOSConsole()
        with mock.patch.object(c, "guided_setup") as setup, \
             mock.patch.object(c, "_recon_summary"):
            c.set_target("/tmp")
        self.assertEqual(c.target, Path("/tmp").resolve())
        setup.assert_called_once()

    def test_nonexistent_local_file_rejected(self):
        c = VOSConsole()
        with mock.patch.object(c, "_clone_target") as clone:
            c.set_target("/definitely/not/here.txt")
        clone.assert_not_called()


class TestLoopResilience(unittest.TestCase):
    """The console loop must survive bad commands and prompt errors (review)."""

    def test_command_exception_does_not_kill_loop(self):
        import sqlite3

        c = VOSConsole()
        with mock.patch.object(c, "show_banner"), \
             mock.patch.object(c, "show_init_message"), \
             mock.patch(
                 "vos.knowledge.cve_database.CVEDatabase",
                 side_effect=sqlite3.Error("corrupt db"),
             ), \
             mock.patch(
                 "vos.console.console._ConsolePrompt.ask",
                 side_effect=["/kb x", "exit"],
             ):
            c.run()
        self.assertFalse(c.running)

    def test_prompt_exception_does_not_kill_loop(self):
        c = VOSConsole()
        with mock.patch.object(c, "show_banner"), \
             mock.patch.object(c, "show_init_message"), \
             mock.patch(
                 "vos.console.console._ConsolePrompt.ask",
                 side_effect=[RuntimeError("rich abort"), "exit"],
             ):
            c.run()
        self.assertFalse(c.running)

    def test_eof_exits_cleanly(self):
        c = VOSConsole()
        with mock.patch.object(c, "show_banner"), \
             mock.patch.object(c, "show_init_message"), \
             mock.patch(
                 "vos.console.console._ConsolePrompt.ask",
                 side_effect=EOFError,
             ):
            c.run()  # must not raise


class TestFindingSelection(unittest.TestCase):
    def test_select_by_index_and_id(self):
        confirmed = [{"vuln_id": "sqli"}, {"vuln_id": "rce"}]
        self.assertEqual(VOSConsole._select_finding("2", confirmed)["vuln_id"], "rce")
        self.assertEqual(
            VOSConsole._select_finding("RCE", [{"vuln_id": "rce"}])["vuln_id"], "rce"
        )
        self.assertIsNone(VOSConsole._select_finding("9", confirmed))
        self.assertIsNone(VOSConsole._select_finding("nope", confirmed))


if __name__ == "__main__":
    unittest.main()
