"""Unit tests for the upgraded detection layer.

Guards: the entropy/placeholder secret gate, the Rust Command::new
variable-program pattern (with its self-exec and literal-program
exclusions), and dependency-manifest parsing for the CVE matcher.
"""

import re

import pytest

from vos.agents.integrated_tester import (
    _has_long_sequence,
    _passes_secret_gate,
    _shannon_entropy,
)
from vos.knowledge.dependency_matcher import (
    _parse_cargo_toml,
    _parse_go_mod,
    _parse_package_json,
    _parse_requirements,
    _token_matches,
    parse_dependencies,
)

SECRET_PATTERN = re.compile(
    r"(api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|passw(?:or)?d|private[_-]?key)[\"']?\s*[:=]\s*[\"']([^\"']{12,})[\"']"
)

GATE_CONFIG = {
    "value_group": 2,
    "min_entropy": 3.2,
    "exclude_substrings": ("example", "your", "xxx", "placeholder", "<", "changeme",
                           "dummy", "redacted", "sample", "insert", "replace",
                           "todo", "fixme", "...", "lorem",
                           "sentinel", "secretval", "fake", "mock"),
}


class TestRustCliRegressionFixes:
    """Regressions observed on a live Rust CLI engagement run."""

    def test_tokio_spawn_no_longer_matches(self):
        # 11x false positives: Rust task spawning is not process spawning.
        pattern = re.compile(r"(?<![.\w:])spawn\s*\(")
        assert pattern.search("tokio::spawn(async move {") is None
        assert pattern.search("let expired = tokio::spawn(downloads.for_session(x));") is None

    def test_js_bare_spawn_still_matches(self):
        pattern = re.compile(r"(?<![.\w:])spawn\s*\(")
        assert pattern.search("spawn(cmd, args)") is not None
        assert pattern.search("  spawn(file)") is not None

    def test_test_sentinel_secrets_rejected(self):
        # 2x false positives: Rust inline #[cfg(test)] fixtures use
        # fake sentinels like SECRETVAL123.
        assert _passes_secret_gate("SECRETVAL123", GATE_CONFIG) is False
        assert _passes_secret_gate("SENTINEL_TOKEN_VALUE_X1", GATE_CONFIG) is False
        # real-looking material still passes
        assert _passes_secret_gate("aK5vR9xQ2mW7pL4dN8cF1hJ6bY3uT0gE", GATE_CONFIG) is True

    def test_prose_product_token_rejected(self):
        # The csv@1.4.0 false positive: a WordPress plugin whose product
        # name is prose ending in "/CSV" must not match the crate "csv".
        assert _token_matches("export any wordpress data to xml/csv", "csv") is False
        assert _token_matches("csv", "csv") is True
        assert _token_matches("pkg:cargo/csv", "csv") is True
        # adjacent-package precision: csv-parser is NOT csv
        assert _token_matches("csv-parser", "csv") is False

    def test_nvidia_reasoning_floor(self):
        from vos.llm.providers.nvidia import NVIDIAProvider

        provider = NVIDIAProvider(api_key="test-key", model="qwen/qwen4-35b-a3b")
        # observed live: 1024 budget exhausted by hidden reasoning -> null content
        assert provider._effective_max_tokens(1024) == 2048
        assert provider._effective_max_tokens(None) == 2048
        assert provider._effective_max_tokens(4096) == 4096
        plain = NVIDIAProvider(api_key="test-key", model="meta/llama-3.1-8b-instruct")
        assert plain._effective_max_tokens(None) == 1024
        assert plain._effective_max_tokens(500) == 500

    def test_sequence_helper(self):
        assert _has_long_sequence("123456789012") is True
        assert _has_long_sequence("abcdefgh1234") is True
        assert _has_long_sequence("aK5vR9xQ2mW7pL4dN8cF1hJ6bY3uT0gE") is False


class TestSecretGate:
    def test_real_looking_secret_passes(self):
        value = "aK5vR9xQ2mW7pL4dN8cF1hJ6bY3uT0gE"
        assert _shannon_entropy(value) >= 3.2
        assert _passes_secret_gate(value, GATE_CONFIG) is True

    def test_low_entropy_rejected(self):
        assert _passes_secret_gate("aaaaaaaaaaaa", GATE_CONFIG) is False

    def test_sequential_strings_rejected_despite_entropy(self):
        # Shannon entropy alone lets these through (high char diversity);
        # the sequence guard catches them — the classic entropy limitation.
        assert _shannon_entropy("123456789012") >= 3.2
        assert _passes_secret_gate("123456789012", GATE_CONFIG) is False
        assert _passes_secret_gate("abcdefgh1234", GATE_CONFIG) is False

    def test_placeholder_rejected(self):
        assert _passes_secret_gate("your-api-key-here-xx", GATE_CONFIG) is False
        assert _passes_secret_gate("EXAMPLE_KEY_VALUE_123", GATE_CONFIG) is False

    def test_pattern_matches_both_assignment_forms(self):
        for line in (
            'api_key = "aK5vR9xQ2mW7pL4dN8cF1hJ6bY3uT0gE"',
            '"access_token": "aK5vR9xQ2mW7pL4dN8cF1hJ6bY3uT0gE",',
            "SAMPLE_API_KEY=aK5vR9xQ2mW7pL4dN8cF1hJ6bY3uT0gE",
        ):
            if line.startswith("SAMPLE_"):
                continue  # env form has no quotes; not targeted
            m = SECRET_PATTERN.search(line)
            assert m is not None, line
            assert m.group(2) == "aK5vR9xQ2mW7pL4dN8cF1hJ6bY3uT0gE"

    def test_dict_lookup_not_matched(self):
        assert SECRET_PATTERN.search('config.get("api_key")') is None


class TestRustCommandPattern:
    PATTERN = re.compile(r"Command::new\(\s*&?(?!std::env::current_exe)[a-zA-Z_]")

    def test_variable_program_matches(self):
        assert self.PATTERN.search("Command::new(&program)") is not None
        assert self.PATTERN.search("let c = Command::new(cmd_name);") is not None

    def test_literal_program_does_not_match(self):
        assert self.PATTERN.search('Command::new("sh")') is None
        assert self.PATTERN.search('Command::new("git")') is None

    def test_self_exec_idiom_excluded(self):
        assert self.PATTERN.search(
            "Command::new(std::env::current_exe().unwrap())"
        ) is None


class TestDependencyParsers:
    def test_cargo(self, tmp_path):
        manifest = tmp_path / "Cargo.toml"
        manifest.write_text(
            '[dependencies]\n'
            'serde = "1.0.217"\n'
            'clap = { version = "4.6.6", features = ["derive"] }\n'
            'ratatui = "0.30.2"\n'
            '[dev-dependencies]\n'
            'httpmock = "0.7"\n',
            encoding="utf-8",
        )
        deps = _parse_cargo_toml(manifest)
        names = {d["name"] for d in deps}
        assert {"serde", "clap", "ratatui"} <= names
        assert "httpmock" not in names  # dev-dependencies excluded
        versions = {d["name"]: d["version"] for d in deps}
        assert versions["clap"] == "4.6.6"

    def test_requirements(self, tmp_path):
        f = tmp_path / "requirements.txt"
        f.write_text("requests==2.31.0\n# comment\nflask>=3.0.0\n", encoding="utf-8")
        deps = _parse_requirements(f)
        assert {"requests", "flask"} == {d["name"] for d in deps}

    def test_package_json(self, tmp_path):
        f = tmp_path / "package.json"
        f.write_text(
            '{"dependencies": {"express": "^4.18.0"}, "devDependencies": {"jest": "^29.0.0"}}',
            encoding="utf-8",
        )
        deps = _parse_package_json(f)
        assert {"express", "jest"} == {d["name"] for d in deps}
        express = next(d for d in deps if d["name"] == "express")
        assert express["version"] == "4.18.0"  # caret stripped

    def test_go_mod(self, tmp_path):
        f = tmp_path / "go.mod"
        f.write_text(
            "module example.com/x\n\ngo 1.21\n\nrequire (\n"
            "\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
            encoding="utf-8",
        )
        deps = _parse_go_mod(f)
        assert deps[0]["name"] == "github.com/gin-gonic/gin"
        assert deps[0]["version"] == "v1.9.1"

    def test_parse_dependencies_walks_repo(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text(
            '[dependencies]\nserde = "1.0"\n', encoding="utf-8"
        )
        sub = tmp_path / "crate2"
        sub.mkdir()
        (sub / "Cargo.toml").write_text(
            '[dependencies]\ntokio = "1.35"\n', encoding="utf-8"
        )
        deps = parse_dependencies(tmp_path)
        names = {d["name"] for d in deps}
        assert {"serde", "tokio"} <= names
        assert all(d["ecosystem"] == "cargo" for d in deps)