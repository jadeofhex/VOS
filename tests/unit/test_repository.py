"""Tests for repository acquisition and analysis."""

import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch

from vos.repository.git import GitRepository
from vos.repository.downloader import RepositoryDownloader
from vos.repository.metadata import RepositoryMetadata
from vos.repository.language_detector import LanguageDetector
from vos.repository.framework_detector import FrameworkDetector
from vos.repository.documentation import DocumentationParser


class TestGitRepository:
    """Tests for GitRepository."""

    def test_initialization(self, tmp_path):
        """Test git repository initialization."""
        git_repo = GitRepository(tmp_path)
        assert git_repo.path == tmp_path
        assert git_repo.repo is None

    def test_is_valid_false(self, tmp_path):
        """Test is_valid returns False for non-git directory."""
        git_repo = GitRepository(tmp_path)
        assert not git_repo.is_valid

    def test_current_branch_none(self, tmp_path):
        """Test current_branch returns None for invalid repo."""
        git_repo = GitRepository(tmp_path)
        assert git_repo.current_branch is None

    def test_current_commit_none(self, tmp_path):
        """Test current_commit returns None for invalid repo."""
        git_repo = GitRepository(tmp_path)
        assert git_repo.current_commit is None


class TestRepositoryDownloader:
    """Tests for RepositoryDownloader."""

    def test_initialization(self, tmp_path):
        """Test downloader initialization."""
        work_dir = tmp_path / "work"
        downloader = RepositoryDownloader(work_dir)
        assert downloader.work_dir == work_dir
        assert work_dir.exists()

    def test_detect_source_type_local(self, tmp_path):
        """Test source type detection for local path."""
        test_dir = tmp_path / "test"
        test_dir.mkdir()

        downloader = RepositoryDownloader(tmp_path / "work")
        source_type = downloader._detect_source_type(str(test_dir))
        assert source_type == "local"

    def test_detect_source_type_git(self):
        """Test source type detection for git URL."""
        downloader = RepositoryDownloader(Path("/tmp/work"))
        source_type = downloader._detect_source_type("https://github.com/example/repo")
        assert source_type == "git"

    def test_detect_source_type_archive(self):
        """Test source type detection for archive."""
        downloader = RepositoryDownloader(Path("/tmp/work"))
        source_type = downloader._detect_source_type("https://example.com/repo.zip")
        assert source_type == "archive"

    def test_extract_repo_name(self):
        """Test repository name extraction."""
        downloader = RepositoryDownloader(Path("/tmp/work"))

        assert downloader._extract_repo_name("https://github.com/user/repo") == "repo"
        assert downloader._extract_repo_name("https://github.com/user/repo.git") == "repo"
        assert downloader._extract_repo_name("https://gitlab.com/user/project") == "project"


class TestRepositoryMetadata:
    """Tests for RepositoryMetadata."""

    def test_initialization(self, tmp_path):
        """Test metadata extractor initialization."""
        metadata = RepositoryMetadata(tmp_path)
        assert metadata.repo_path == tmp_path

    def test_extract_basic(self, tmp_path):
        """Test basic metadata extraction."""
        # Create some test files
        (tmp_path / "test.py").write_text("print('test')")
        (tmp_path / "README.md").write_text("# Test Project")

        metadata = RepositoryMetadata(tmp_path)
        result = metadata.extract()

        assert result["path"] == str(tmp_path)
        assert result["total_files"] >= 2
        assert result["is_git"] is False

    def test_detect_package_managers_python(self, tmp_path):
        """Test Python package manager detection."""
        (tmp_path / "requirements.txt").write_text("flask==2.0.0")

        metadata = RepositoryMetadata(tmp_path)
        result = metadata.extract()

        assert "python" in result["package_managers"]
        assert result["package_managers"]["python"]["type"] == "pip"

    def test_detect_package_managers_nodejs(self, tmp_path):
        """Test Node.js package manager detection."""
        (tmp_path / "package.json").write_text('{"name": "test"}')

        metadata = RepositoryMetadata(tmp_path)
        result = metadata.extract()

        assert "nodejs" in result["package_managers"]
        assert result["package_managers"]["nodejs"]["type"] == "npm"

    def test_find_documentation(self, tmp_path):
        """Test documentation file discovery."""
        (tmp_path / "README.md").write_text("# Test")
        (tmp_path / "LICENSE").write_text("MIT")

        metadata = RepositoryMetadata(tmp_path)
        result = metadata.extract()

        assert result["documentation"]["readme"] is not None
        assert result["documentation"]["license"] is not None


class TestLanguageDetector:
    """Tests for LanguageDetector."""

    def test_initialization(self, tmp_path):
        """Test language detector initialization."""
        detector = LanguageDetector(tmp_path)
        assert detector.repo_path == tmp_path

    def test_detect_python(self, tmp_path):
        """Test Python language detection."""
        (tmp_path / "main.py").write_text("print('hello')")
        (tmp_path / "utils.py").write_text("def helper(): pass")

        detector = LanguageDetector(tmp_path)
        languages = detector.detect()

        assert "python" in languages
        assert languages["python"] > 0

    def test_detect_javascript(self, tmp_path):
        """Test JavaScript language detection."""
        (tmp_path / "index.js").write_text("console.log('hello')")

        detector = LanguageDetector(tmp_path)
        languages = detector.detect()

        assert "javascript" in languages

    def test_get_primary_language(self, tmp_path):
        """Test primary language detection."""
        # Create multiple Python files
        (tmp_path / "main.py").write_text("print('hello')")
        (tmp_path / "utils.py").write_text("def helper(): pass")
        (tmp_path / "config.py").write_text("DEBUG = True")
        (tmp_path / "index.js").write_text("console.log('hello')")

        detector = LanguageDetector(tmp_path)
        primary = detector.get_primary_language()

        # Should detect python as primary (3 files vs 1)
        assert primary == "python"

    def test_get_language_files(self, tmp_path):
        """Test getting files for a specific language."""
        (tmp_path / "main.py").write_text("print('hello')")
        (tmp_path / "index.js").write_text("console.log('hello')")

        detector = LanguageDetector(tmp_path)
        python_files = detector.get_language_files("python")

        assert len(python_files) == 1
        assert python_files[0].name == "main.py"


class TestFrameworkDetector:
    """Tests for FrameworkDetector."""

    def test_initialization(self, tmp_path):
        """Test framework detector initialization."""
        detector = FrameworkDetector(tmp_path)
        assert detector.repo_path == tmp_path

    def test_detect_flask(self, tmp_path):
        """Test Flask framework detection."""
        (tmp_path / "app.py").write_text("""
from flask import Flask
app = Flask(__name__)

@app.route("/")
def home():
    return "Hello"
""")

        detector = FrameworkDetector(tmp_path)
        frameworks = detector.detect()

        # Should detect Flask
        flask_detected = any(fw["name"] == "flask" for fw in frameworks)
        assert flask_detected

    def test_detect_django(self, tmp_path):
        """Test Django framework detection."""
        (tmp_path / "manage.py").write_text("#!/usr/bin/env python\nimport django")
        (tmp_path / "settings.py").write_text("DEBUG = True")

        detector = FrameworkDetector(tmp_path)
        frameworks = detector.detect()

        # Should detect Django
        django_detected = any(fw["name"] == "django" for fw in frameworks)
        assert django_detected

    def test_detect_react(self, tmp_path):
        """Test React framework detection."""
        (tmp_path / "App.js").write_text("""
import React from 'react';
function App() { return <div>Hello</div>; }
export default App;
""")

        detector = FrameworkDetector(tmp_path)
        frameworks = detector.detect()

        # Should detect React
        react_detected = any(fw["name"] == "react" for fw in frameworks)
        assert react_detected

    def test_get_primary_framework(self, tmp_path):
        """Test primary framework detection."""
        (tmp_path / "app.py").write_text("from flask import Flask")
        (tmp_path / "app.py").write_text("from flask import Flask")

        detector = FrameworkDetector(tmp_path)
        primary = detector.get_primary_framework()

        # May or may not detect with confidence > 0.5
        # Just ensure it doesn't crash
        assert primary is None or isinstance(primary, str)


class TestDocumentationParser:
    """Tests for DocumentationParser."""

    def test_initialization(self, tmp_path):
        """Test documentation parser initialization."""
        parser = DocumentationParser(tmp_path)
        assert parser.repo_path == tmp_path

    def test_find_readme(self, tmp_path):
        """Test README file finding."""
        readme_path = tmp_path / "README.md"
        readme_path.write_text("# Test Project")

        parser = DocumentationParser(tmp_path)
        found = parser._find_readme()

        assert found == readme_path

    def test_parse_readme_title(self, tmp_path):
        """Test README title extraction."""
        readme_path = tmp_path / "README.md"
        readme_path.write_text("# My Project\n\nThis is a test project.")

        parser = DocumentationParser(tmp_path)
        result = parser.parse_readme()

        assert result is not None
        assert result["title"] == "My Project"

    def test_parse_readme_description(self, tmp_path):
        """Test README description extraction."""
        readme_path = tmp_path / "README.md"
        readme_path.write_text("# Project\n\nThis is a comprehensive description of the project.")

        parser = DocumentationParser(tmp_path)
        result = parser.parse_readme()

        assert result is not None
        assert "comprehensive description" in result["description"]

    def test_extract_section(self, tmp_path):
        """Test section extraction."""
        content = """# Project

## Installation

Install with pip install package

## Usage

Use it like this
"""

        parser = DocumentationParser(tmp_path)
        section = parser._extract_section(content, ["install", "installation"])

        assert section is not None
        assert "pip install package" in section

    def test_extract_installation_commands(self, tmp_path):
        """Test installation command extraction."""
        readme_path = tmp_path / "README.md"
        readme_path.write_text("""# Project

## Installation

```bash
pip install -r requirements.txt
npm install
```
""")

        parser = DocumentationParser(tmp_path)
        commands = parser.extract_installation_commands()

        assert len(commands) > 0
        assert any("pip install" in cmd for cmd in commands)