from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from social_core.backends.base import BaseAuth
    from social_core.storage import PartialMixin
    from social_core.strategy import BaseStrategy


@runtime_checkable
class PipelineStepProtocol(Protocol):
    """Structural protocol defining the class-based pipeline step contract."""

    def __init__(self, *args: Any, **kwargs: Any) -> None: ...

    def run_authenticate(self) -> dict[str, Any] | Any | None: ...

    def run_disconnect(self) -> dict[str, Any] | Any | None: ...


class BasePipelineStep:
    """Base class for class-based pipeline steps (CBPS).

    Subclasses are instantiated per pipeline step execution with the current
    pipeline context and must override :meth:`run_authenticate` and/or
    :meth:`run_disconnect` depending on which pipeline(s) they participate in.
    """

    def __init__(
        self,
        *args: Any,
        strategy: BaseStrategy[Any] | None = None,
        backend: BaseAuth[Any] | None = None,
        user: Any | None = None,
        response: dict[str, Any] | None = None,
        details: dict[str, Any] | None = None,
        pipeline_index: int = 0,
        **kwargs: Any,
    ) -> None:
        """Initialize the step with the current pipeline context.

        Context parameters are keyword-only so positional pipeline ``*args``
        forwarded by ``run_pipeline`` bind cleanly to ``self.extra_args``
        without colliding with ``strategy``. Parameters default to ``None`` /
        ``0`` so steps can be instantiated directly in isolated unit tests
        without synthesizing the full pipeline context.
        """
        self.strategy = strategy
        self.backend = backend
        self.user = user
        self.response: dict[str, Any] = response if response is not None else {}
        self.details: dict[str, Any] = details if details is not None else {}
        self.pipeline_index = pipeline_index
        self.extra_args = args
        self.extra_kwargs = kwargs
        # Populated automatically by @partial / @partial_step before the step
        # method executes; remains None for non-partial steps.
        self.current_partial: PartialMixin | None = None

    def run_authenticate(self) -> dict[str, Any] | Any | None:
        """Execute this step as part of the authentication pipeline."""
        # Fail loudly rather than silently no-oping so misconfigured steps
        # wired into the wrong pipeline are caught immediately.
        raise NotImplementedError("Subclasses must implement run_authenticate().")

    def run_disconnect(self) -> dict[str, Any] | Any | None:
        """Execute this step as part of the disconnect pipeline."""
        raise NotImplementedError("Subclasses must implement run_disconnect().")

    def __repr__(self) -> str:
        """Return a concise, non-PII representation for logging and debugging."""
        backend_name = getattr(self.backend, "name", "unknown")
        # Avoid logging user IDs or usernames so exception/debug output never
        # leaks local user identifiers or personal data.
        user_status = "authenticated" if self.user is not None else "anonymous"
        return f"<{self.__class__.__name__} backend={backend_name} user={user_status}>"
