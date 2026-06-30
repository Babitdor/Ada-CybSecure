"""Backend configuration for Deep Agents.

Configures filesystem routing for Shannon's directory structure:
- /workspace/ (repo path) → FilesystemBackend (real disk)
- /deliverables/ → FilesystemBackend (real disk)
- /audit/ → StoreBackend (persistent cross-thread if store available)

Mirrors the path configuration in apps/worker/src/services/container.ts
"""

from deepagents.backends import CompositeBackend, FilesystemBackend, StateBackend, StoreBackend
from langgraph.store.memory import InMemoryStore


def create_shannon_backend(
    repo_path: str,
    deliverables_subdir: str = ".shannon/deliverables",
    store: InMemoryStore | None = None,
) -> CompositeBackend:
    """Create a CompositeBackend for Shannon's directory structure.

    Routes:
    - repo_path/* → FilesystemBackend (real disk access for codebase)
    - deliverables/* → FilesystemBackend (real disk for deliverable files)
    - /memories/* → StoreBackend (persistent across threads when store provided)
                     or StateBackend (ephemeral fallback)
    """
    from pathlib import Path as _Path

    deliverables_path = str(_Path(repo_path) / deliverables_subdir)

    routes: dict[str, StateBackend | FilesystemBackend | StoreBackend] = {
        repo_path: FilesystemBackend(root_dir=repo_path, virtual_mode=True),
    }

    if deliverables_path != repo_path:
        routes[deliverables_path] = FilesystemBackend(root_dir=deliverables_path, virtual_mode=True)

    # /memories/ route — persistent across threads when store is provided,
    # ephemeral fallback when no store is available.
    if store is not None:
        routes["/memories/"] = StoreBackend(store=store)
    else:
        routes["/memories/"] = StateBackend()

    return CompositeBackend(
        default=FilesystemBackend(root_dir=repo_path, virtual_mode=True) if repo_path else StateBackend(),
        routes=routes,
    )
