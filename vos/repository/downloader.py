"""Repository downloader and acquisition."""

import logging
import shutil
import tarfile
import zipfile
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import httpx

from vos.repository.git import GitRepository

logger = logging.getLogger(__name__)


class RepositoryDownloader:
    """Downloads and acquires repositories from various sources."""

    def __init__(self, work_dir: Path):
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def download(
        self,
        source: str,
        branch: Optional[str] = None,
        commit: Optional[str] = None,
    ) -> Optional[Path]:
        """Download a repository from various sources.

        Args:
            source: Repository URL, local path, or archive path
            branch: Branch to checkout (for git repos)
            commit: Specific commit (for git repos)

        Returns:
            Path to downloaded repository, or None if failed
        """
        # Determine source type
        source_type = self._detect_source_type(source)

        if source_type == "git":
            return self._download_git(source, branch, commit)
        elif source_type == "local":
            return self._handle_local(source)
        elif source_type == "archive":
            return self._extract_archive(source)
        else:
            logger.error(f"Unknown source type: {source}")
            return None

    def _detect_source_type(self, source: str) -> str:
        """Detect the type of source."""
        # Local path
        if Path(source).exists():
            return "local"

        # URL
        parsed = urlparse(source)
        if parsed.scheme in ("http", "https", "git", "ssh"):
            # Check if it's an archive
            if source.endswith((".zip", ".tar.gz", ".tgz", ".tar.bz2")):
                return "archive"
            return "git"

        # Assume git URL if it looks like one
        if "github.com" in source or "gitlab.com" in source or "bitbucket.org" in source:
            return "git"

        return "unknown"

    def _download_git(
        self,
        url: str,
        branch: Optional[str] = None,
        commit: Optional[str] = None,
    ) -> Optional[Path]:
        """Download a git repository."""
        # Generate target directory name
        repo_name = self._extract_repo_name(url)
        target_dir = self.work_dir / repo_name

        # Remove if exists
        if target_dir.exists():
            logger.info(f"Removing existing directory: {target_dir}")
            shutil.rmtree(target_dir)

        # Clone
        git_repo = GitRepository(target_dir)
        if git_repo.clone(url, branch=branch, commit=commit):
            return target_dir

        return None

    def _handle_local(self, source: str) -> Optional[Path]:
        """Handle a local directory or archive."""
        path = Path(source)

        if path.is_dir():
            # Return the path as-is for local directories
            return path
        elif path.is_file():
            # It's an archive
            return self._extract_archive(str(path))
        else:
            logger.error(f"Path does not exist: {source}")
            return None

    def _extract_archive(self, archive_path: str) -> Optional[Path]:
        """Extract an archive file."""
        path = Path(archive_path)

        if not path.exists():
            logger.error(f"Archive not found: {archive_path}")
            return None

        # Generate extraction directory
        extract_dir = self.work_dir / path.stem
        extract_dir.mkdir(parents=True, exist_ok=True)

        try:
            if path.suffix == ".zip" or (path.suffix == ".gz" and path.suffixes[-2] == ".tar"):
                if path.suffix == ".zip":
                    with zipfile.ZipFile(path, "r") as zip_ref:
                        zip_ref.extractall(extract_dir)
                else:
                    with tarfile.open(path, "r:gz") as tar_ref:
                        tar_ref.extractall(extract_dir)
            elif path.suffix in (".tar", ".tar.bz2", ".tar.xz"):
                with tarfile.open(path, "r:*") as tar_ref:
                    tar_ref.extractall(extract_dir)
            else:
                logger.error(f"Unsupported archive format: {path.suffix}")
                return None

            logger.info(f"Extracted {path} to {extract_dir}")
            return extract_dir

        except Exception as e:
            logger.error(f"Failed to extract archive: {e}")
            return None

    def _extract_repo_name(self, url: str) -> str:
        """Extract repository name from URL."""
        # Remove .git suffix
        url = url.rstrip("/")
        if url.endswith(".git"):
            url = url[:-4]

        # Get last part of path
        parts = url.split("/")
        repo_name = parts[-1] if parts else "repository"

        # Clean up
        repo_name = repo_name.replace(":", "_").replace("@", "_")

        return repo_name

    def download_with_progress(
        self,
        source: str,
        branch: Optional[str] = None,
        commit: Optional[str] = None,
        progress_callback: Optional[callable] = None,
    ) -> Optional[Path]:
        """Download with progress callback.

        Args:
            source: Repository source
            branch: Branch to checkout
            commit: Specific commit
            progress_callback: Callback function for progress updates

        Returns:
            Path to downloaded repository
        """
        if progress_callback:
            progress_callback("Starting download...")

        result = self.download(source, branch, commit)

        if result and progress_callback:
            progress_callback("Download complete")

        return result