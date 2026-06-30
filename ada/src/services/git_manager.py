"""Serialized git operations with semaphore for parallel safety.

Mirrors apps/worker/src/services/git-manager.ts
"""

import asyncio
from pathlib import Path


class GitSemaphore:
    """Serializes git operations to prevent index.lock conflicts during parallel agent execution."""

    def __init__(self):
        self._lock = asyncio.Lock()

    async def run(self, repo_path: str, *args: str) -> tuple[str, str]:
        """Run a git command with exclusive access."""
        async with self._lock:
            return await _run_git(repo_path, *args)


# Module-level global semaphore
_git_semaphore = GitSemaphore()


async def _run_git(repo_path: str, *args: str) -> tuple[str, str]:
    """Run a git command and return (stdout, stderr)."""
    import subprocess

    cmd = ["git", *args]
    result = await asyncio.get_event_loop().run_in_executor(
        None,
        lambda: subprocess.run(
            cmd,
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=120,
        ),
    )
    if result.returncode != 0:
        from ada.src.types.errors import PentestError
        raise PentestError(
            f"Git command failed: {' '.join(cmd)}: {result.stderr.strip()}",
            "filesystem",
            True,
            {"stdout": result.stdout, "stderr": result.stderr, "args": args},
        )
    return result.stdout, result.stderr


async def is_git_repository(directory: str) -> bool:
    """Check if a directory is a git repository."""
    try:
        await _run_git(directory, "rev-parse", "--git-dir")
        return True
    except Exception:
        return False


async def get_changed_files(repo_path: str) -> list[str]:
    """Get list of changed files from git status."""
    stdout, _ = await _git_semaphore.run(repo_path, "status", "--porcelain")
    return [line.strip() for line in stdout.splitlines() if line.strip()]


async def create_git_checkpoint(deliverables_path: str, agent_name: str, attempt_number: int, logger) -> str | None:
    """Create a git checkpoint before agent execution."""
    try:
        repo_path = _find_repo_root(deliverables_path)
        # Stage all changes
        await _git_semaphore.run(repo_path, "add", "-A")
        # Create checkpoint commit
        msg = f"checkpoint: before {agent_name} (attempt {attempt_number})"
        await _git_semaphore.run(repo_path, "commit", "-m", msg, "--allow-empty", "--no-verify")
        # Get the hash
        stdout, _ = await _git_semaphore.run(repo_path, "rev-parse", "HEAD")
        commit_hash = stdout.strip()
        logger.info(f"Created git checkpoint at {commit_hash[:8]}")
        return commit_hash
    except Exception as e:
        logger.warn(f"Git checkpoint failed: {e}")
        return None


async def rollback_git_workspace(deliverables_path: str, reason: str, logger) -> bool:
    """Rollback git workspace to last checkpoint."""
    try:
        repo_path = _find_repo_root(deliverables_path)
        await _git_semaphore.run(repo_path, "checkout", "--", ".")
        logger.info(f"Rolled back workspace: {reason}")
        return True
    except Exception as e:
        logger.warn(f"Rollback failed: {e}")
        return False


async def commit_git_success(deliverables_path: str, agent_name: str, logger) -> bool:
    """Commit deliverables on successful agent execution."""
    try:
        repo_path = _find_repo_root(deliverables_path)
        await _git_semaphore.run(repo_path, "add", "-A")
        await _git_semaphore.run(repo_path, "commit", "-m", f"deliverables: {agent_name}", "--allow-empty", "--no-verify")
        logger.info(f"Committed deliverables for {agent_name}")
        return True
    except Exception as e:
        logger.warn(f"Commit failed: {e}")
        return False


async def get_git_commit_hash(deliverables_path: str) -> str | None:
    """Get the current HEAD commit hash."""
    try:
        repo_path = _find_repo_root(deliverables_path)
        stdout, _ = await _git_semaphore.run(repo_path, "rev-parse", "HEAD")
        return stdout.strip()
    except Exception:
        return None


def _find_repo_root(deliverables_path: str) -> str:
    """Find the git repo root from a deliverables path."""
    path = Path(deliverables_path)
    # Walk up looking for .git
    for parent in [path] + list(path.parents):
        if (parent / ".git").exists():
            return str(parent)
    return str(path)

def deliverables_dir(repo_path: str, subdir: str = ".shannon/deliverables") -> str:
    """Resolve the deliverables directory for a given repo path."""
    path = Path(repo_path)
    for part in subdir.split("/"):
        path = path / part
    return str(path)
