"""Git repository operations."""

import logging
from pathlib import Path
from typing import Optional

from git import Repo, GitCommandError, InvalidGitRepositoryError

logger = logging.getLogger(__name__)


class GitRepository:
    """Manages Git repository operations."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.repo: Optional[Repo] = None

        if self.path.exists():
            try:
                self.repo = Repo(self.path)
            except InvalidGitRepositoryError:
                logger.warning(f"Not a valid git repository: {path}")

    @property
    def is_valid(self) -> bool:
        """Check if this is a valid git repository."""
        return self.repo is not None

    @property
    def current_branch(self) -> Optional[str]:
        """Get the current branch name."""
        if not self.repo:
            return None
        try:
            return self.repo.active_branch.name
        except (TypeError, ValueError):
            # Detached HEAD or invalid branch
            return None

    @property
    def current_commit(self) -> Optional[str]:
        """Get the current commit SHA."""
        if not self.repo:
            return None
        try:
            return self.repo.head.commit.hexsha
        except ValueError:
            return None

    @property
    def remote_url(self) -> Optional[str]:
        """Get the remote URL."""
        if not self.repo:
            return None
        try:
            return self.repo.remotes.origin.url
        except (IndexError, ValueError, AttributeError):
            return None

    def clone(
        self,
        url: str,
        branch: Optional[str] = None,
        commit: Optional[str] = None,
        depth: Optional[int] = None,
    ) -> bool:
        """Clone a repository.

        Args:
            url: Repository URL
            branch: Branch to checkout (optional)
            commit: Specific commit to checkout (optional)
            depth: Create shallow clone with given depth (optional)

        Returns:
            True if successful, False otherwise
        """
        try:
            logger.info(f"Cloning {url} to {self.path}")

            # Clone options
            clone_kwargs = {}
            if depth:
                clone_kwargs["depth"] = depth
            if branch:
                clone_kwargs["branch"] = branch

            # Clone the repository
            self.repo = Repo.clone_from(url, self.path, **clone_kwargs)

            # Checkout specific commit if requested
            if commit and not branch:
                self.repo.git.checkout(commit)

            logger.info(f"Successfully cloned {url}")
            return True

        except GitCommandError as e:
            logger.error(f"Git command error: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to clone repository: {e}")
            return False

    def pull(self) -> bool:
        """Pull latest changes."""
        if not self.repo:
            return False

        try:
            self.repo.remotes.origin.pull()
            return True
        except GitCommandError as e:
            logger.error(f"Failed to pull: {e}")
            return False

    def checkout(self, branch: str) -> bool:
        """Checkout a branch."""
        if not self.repo:
            return False

        try:
            self.repo.git.checkout(branch)
            return True
        except GitCommandError as e:
            logger.error(f"Failed to checkout {branch}: {e}")
            return False

    def get_commit_history(self, limit: int = 10) -> list[dict]:
        """Get recent commit history."""
        if not self.repo:
            return []

        commits = []
        try:
            for commit in self.repo.iter_commits(max_count=limit):
                commits.append({
                    "sha": commit.hexsha,
                    "author": str(commit.author),
                    "date": commit.committed_datetime.isoformat(),
                    "message": commit.message.strip(),
                })
        except Exception as e:
            logger.error(f"Failed to get commit history: {e}")

        return commits

    def get_changed_files(self, since_commit: Optional[str] = None) -> list[str]:
        """Get files changed since a commit."""
        if not self.repo:
            return []

        try:
            if since_commit:
                # Files changed since commit
                diff = self.repo.git.diff("--name-only", f"{since_commit}..HEAD")
            else:
                # Uncommitted changes
                diff = self.repo.git.diff("--name-only", "HEAD")

            return [f for f in diff.split("\n") if f]
        except GitCommandError:
            return []