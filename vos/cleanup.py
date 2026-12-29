"""
VOS Cleanup and Workspace Management

Automated cleanup of repositories, test files, and workspace management.
"""

import shutil
import os
from pathlib import Path
from typing import List, Dict, Optional
from dataclasses import dataclass
from datetime import datetime
from rich.console import Console
from rich.table import Table

console = Console()


@dataclass
class CleanupResult:
    """Result of cleanup operation"""
    deleted_repos: List[str]
    deleted_files: List[str]
    space_freed_mb: float
    errors: List[str]


class VOSCleaner:
    """
    VOS Workspace Cleaner
    
    Removes:
    - Downloaded repositories after testing
    - Test files and scripts
    - Temporary logs
    - Old reports (optional)
    """
    
    # Directories to clean
    REPO_DIRS = [
        "targets",
        "repos", 
        "downloads",
        "clone",
        "repositories",
    ]
    
    # File patterns to remove
    TRASH_PATTERNS = [
        "*.log",
        "test_*.py",
        "scan_*.py",
        "dynamic_*.py",
        "*.tmp",
        "*.temp",
        ".pytest_cache",
        "__pycache__",
        "*.pyc",
        "*.pyo",
        "*.pyd",
    ]
    
    # Files to keep (whitelist)
    KEEP_FILES = [
        "README.md",
        "LICENSE",
        ".gitignore",
        ".env",
        ".env.example",
        "pyproject.toml",
        "Makefile",
        "go.mod",
        "go.sum",
    ]
    
    def __init__(self, base_path: Optional[str] = None):
        """
        Initialize cleaner
        
        Args:
            base_path: Base directory (defaults to VOS root)
        """
        if base_path:
            self.base_path = Path(base_path)
        else:
            # Default to VOS root
            self.base_path = Path(__file__).parent.parent
        
        self.console = console
    
    def cleanup_after_test(self, repo_path: Optional[str] = None) -> CleanupResult:
        """
        Cleanup after completing a test
        
        Args:
            repo_path: Specific repository to remove (optional)
            
        Returns:
            CleanupResult with details
        """
        result = CleanupResult(
            deleted_repos=[],
            deleted_files=[],
            space_freed_mb=0.0,
            errors=[]
        )
        
        # Remove specific repo if provided
        if repo_path:
            repo_dir = Path(repo_path)
            if repo_dir.exists() and repo_dir.is_dir():
                try:
                    size = self._get_dir_size(repo_dir)
                    shutil.rmtree(repo_dir)
                    result.deleted_repos.append(str(repo_dir))
                    result.space_freed_mb += size / (1024 * 1024)
                    self.console.print(f"[green]✓ Removed repository: {repo_dir}[/green]")
                except Exception as e:
                    result.errors.append(f"Failed to remove {repo_dir}: {e}")
        
        # Remove all repo directories
        for repo_dir_name in self.REPO_DIRS:
            repo_dir = self.base_path / repo_dir_name
            if repo_dir.exists() and repo_dir.is_dir():
                try:
                    size = self._get_dir_size(repo_dir)
                    shutil.rmtree(repo_dir)
                    result.deleted_repos.append(str(repo_dir))
                    result.space_freed_mb += size / (1024 * 1024)
                    self.console.print(f"[green]✓ Removed directory: {repo_dir}[/green]")
                except Exception as e:
                    result.errors.append(f"Failed to remove {repo_dir}: {e}")
        
        # Remove trash files
        trash_files = self._find_trash_files()
        for file_path in trash_files:
            try:
                size = file_path.stat().st_size
                if file_path.is_dir():
                    shutil.rmtree(file_path)
                else:
                    file_path.unlink()
                result.deleted_files.append(str(file_path))
                result.space_freed_mb += size / (1024 * 1024)
                self.console.print(f"[green]✓ Removed: {file_path.name}[/green]")
            except Exception as e:
                result.errors.append(f"Failed to remove {file_path}: {e}")
        
        return result
    
    def cleanup_workspace(self, keep_reports: bool = True) -> CleanupResult:
        """
        Clean complete VOS workspace
        
        Args:
            keep_reports: Keep report files (default: True)
            
        Returns:
            CleanupResult with details
        """
        result = CleanupResult(
            deleted_repos=[],
            deleted_files=[],
            space_freed_mb=0.0,
            errors=[]
        )
        
        self.console.print("[bold]Cleaning VOS workspace...[/bold]")
        
        # Remove repo directories
        for repo_dir_name in self.REPO_DIRS:
            repo_dir = self.base_path / repo_dir_name
            if repo_dir.exists():
                try:
                    size = self._get_dir_size(repo_dir)
                    shutil.rmtree(repo_dir)
                    result.deleted_repos.append(str(repo_dir))
                    result.space_freed_mb += size / (1024 * 1024)
                except Exception as e:
                    result.errors.append(f"Failed to remove {repo_dir}: {e}")
        
        # Remove trash files
        trash_files = self._find_trash_files(keep_reports=keep_reports)
        for file_path in trash_files:
            try:
                size = file_path.stat().st_size
                if file_path.is_dir():
                    shutil.rmtree(file_path)
                else:
                    file_path.unlink()
                result.deleted_files.append(str(file_path))
                result.space_freed_mb += size / (1024 * 1024)
            except Exception as e:
                result.errors.append(f"Failed to remove {file_path}: {e}")
        
        # Clean pytest cache
        pytest_cache = self.base_path / ".pytest_cache"
        if pytest_cache.exists():
            try:
                shutil.rmtree(pytest_cache)
                self.console.print("[green]✓ Removed .pytest_cache[/green]")
            except Exception as e:
                result.errors.append(f"Failed to remove .pytest_cache: {e}")
        
        # Clean __pycache__ directories
        for pycache in self.base_path.rglob("__pycache__"):
            try:
                shutil.rmtree(pycache)
            except Exception as e:
                result.errors.append(f"Failed to remove {pycache}: {e}")
        
        return result
    
    def _find_trash_files(self, keep_reports: bool = True) -> List[Path]:
        """Find files matching trash patterns"""
        import fnmatch
        
        trash_files = []
        
        for pattern in self.TRASH_PATTERNS:
            if "**" in pattern:
                matches = self.base_path.rglob(pattern)
            else:
                matches = self.base_path.glob(pattern)
            
            for match in matches:
                # Skip if in whitelist
                if match.name in self.KEEP_FILES:
                    continue
                
                # Skip reports if keeping them
                if keep_reports and match.suffix in [".md", ".txt"]:
                    if "REPORT" in match.name.upper() or "STATUS" in match.name.upper():
                        continue
                
                trash_files.append(match)
        
        return trash_files
    
    def _get_dir_size(self, path: Path) -> int:
        """Get directory size in bytes"""
        total = 0
        try:
            for dirpath, dirnames, filenames in os.walk(path):
                for filename in filenames:
                    filepath = os.path.join(dirpath, filename)
                    total += os.path.getsize(filepath)
        except Exception:
            pass
        return total
    
    def list_workspace_contents(self) -> Dict[str, List[str]]:
        """List all workspace contents for review"""
        contents = {
            "directories": [],
            "files": [],
            "reports": [],
            "logs": [],
            "test_scripts": [],
        }
        
        for item in self.base_path.iterdir():
            if item.is_dir():
                if item.name not in [".git", ".venv", "venv", "node_modules"]:
                    contents["directories"].append(item.name)
            else:
                if item.suffix == ".md":
                    contents["reports"].append(item.name)
                elif item.suffix == ".log":
                    contents["logs"].append(item.name)
                elif item.suffix == ".py" and (item.name.startswith("test_") or item.name.startswith("scan_")):
                    contents["test_scripts"].append(item.name)
                else:
                    contents["files"].append(item.name)
        
        return contents
    
    def show_workspace_summary(self):
        """Show workspace summary"""
        contents = self.list_workspace_contents()
        
        table = Table(title="VOS Workspace Contents")
        table.add_column("Type", style="cyan")
        table.add_column("Count", style="magenta")
        table.add_column("Items", style="green")
        
        for category, items in contents.items():
            if items:
                table.add_row(
                    category.replace("_", " ").title(),
                    str(len(items)),
                    ", ".join(items[:5]) + ("..." if len(items) > 5 else "")
                )
        
        self.console.print(table)


def cleanup_after_test(repo_path: Optional[str] = None) -> CleanupResult:
    """
    Convenience function to cleanup after test
    
    Args:
        repo_path: Specific repository to remove (optional)
        
    Returns:
        CleanupResult with details
    """
    cleaner = VOSCleaner()
    return cleaner.cleanup_after_test(repo_path)


def cleanup_workspace(keep_reports: bool = True) -> CleanupResult:
    """
    Convenience function to cleanup workspace
    
    Args:
        keep_reports: Keep report files (default: True)
        
    Returns:
        CleanupResult with details
    """
    cleaner = VOSCleaner()
    return cleaner.cleanup_workspace(keep_reports=keep_reports)


if __name__ == "__main__":
    # Show workspace summary
    cleaner = VOSCleaner()
    cleaner.show_workspace_summary()