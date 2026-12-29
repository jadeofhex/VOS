"""Tests for code intelligence engine."""

import pytest
from pathlib import Path

from vos.code_intelligence import CodeIntelligenceEngine
from vos.code_intelligence.route_discovery import RouteDiscovery


class TestCodeIntelligenceEngine:
    """Tests for CodeIntelligenceEngine."""

    def test_initialization(self, tmp_path):
        """Test engine initialization."""
        engine = CodeIntelligenceEngine(tmp_path)
        assert engine.repo_path == tmp_path

    def test_detect_language_python(self, tmp_path):
        """Test Python language detection."""
        test_file = tmp_path / "test.py"
        test_file.write_text("def test(): pass")

        engine = CodeIntelligenceEngine(tmp_path)
        language = engine._detect_language(test_file)

        assert language == "python"

    def test_detect_language_javascript(self, tmp_path):
        """Test JavaScript language detection."""
        test_file = tmp_path / "test.js"
        test_file.write_text("function test() {}")

        engine = CodeIntelligenceEngine(tmp_path)
        language = engine._detect_language(test_file)

        assert language == "javascript"

    def test_detect_language_typescript(self, tmp_path):
        """Test TypeScript language detection."""
        test_file = tmp_path / "test.ts"
        test_file.write_text("function test(): void {}")

        engine = CodeIntelligenceEngine(tmp_path)
        language = engine._detect_language(test_file)

        assert language == "typescript"

    def test_analyze_file(self, tmp_path):
        """Test file analysis."""
        test_file = tmp_path / "test.py"
        test_file.write_text("""
def hello():
    pass

def world():
    pass
""")

        engine = CodeIntelligenceEngine(tmp_path)
        result = engine.analyze_file(test_file)

        assert result is not None
        assert result["language"] == "python"
        assert "parsed" in result

    def test_analyze_repository(self, tmp_path):
        """Test repository analysis."""
        # Create test files
        (tmp_path / "file1.py").write_text("def test1(): pass")
        (tmp_path / "file2.py").write_text("def test2(): pass")
        (tmp_path / "file3.js").write_text("function test3() {}")

        engine = CodeIntelligenceEngine(tmp_path)
        results = engine.analyze_repository(max_files=10)

        assert results["summary"]["total_files"] >= 2
        assert "python" in results["summary"]["by_language"]


class TestRouteDiscovery:
    """Tests for RouteDiscovery."""

    def test_initialization(self, tmp_path):
        """Test route discovery initialization."""
        discovery = RouteDiscovery(tmp_path)
        assert discovery.repo_path == tmp_path

    def test_discover_flask_routes(self, tmp_path):
        """Test Flask route discovery."""
        flask_file = tmp_path / "app.py"
        flask_file.write_text("""
from flask import Flask
app = Flask(__name__)

@app.route('/home')
def home():
    return 'Home'

@app.route('/about')
def about():
    return 'About'
""")

        discovery = RouteDiscovery(tmp_path)
        routes = discovery.discover_routes(framework="flask")

        assert len(routes) >= 2
        assert any(r["path"] == "/home" for r in routes)
        assert any(r["path"] == "/about" for r in routes)

    def test_discover_fastapi_routes(self, tmp_path):
        """Test FastAPI route discovery."""
        fastapi_file = tmp_path / "main.py"
        fastapi_file.write_text("""
from fastapi import FastAPI
app = FastAPI()

@app.get("/items")
def read_items():
    return []

@app.post("/items")
def create_item():
    return {}
""")

        discovery = RouteDiscovery(tmp_path)
        routes = discovery.discover_routes(framework="fastapi")

        assert len(routes) >= 2
        assert any(r["path"] == "/items" for r in routes)

    def test_build_route_map(self, tmp_path):
        """Test route map building."""
        discovery = RouteDiscovery(tmp_path)

        routes = [
            {"path": "/home", "handler": "home", "method": "GET"},
            {"path": "/about", "handler": "about", "method": "GET"},
            {"path": "/home", "handler": "home_post", "method": "POST"},
        ]

        route_map = discovery.build_route_map(routes)

        assert "/home" in route_map
        assert "/about" in route_map
        assert len(route_map["/home"]) == 2  # GET and POST
        assert len(route_map["/about"]) == 1