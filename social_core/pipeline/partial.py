from __future__ import annotations

from functools import wraps
from typing import TYPE_CHECKING, Any, Never, Protocol, TypeVar, cast, overload

from social_core.utils import (
    PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME,
    PARTIAL_TOKEN_SESSION_NAME,
)

from .base import BasePipelineStep
from .utils import partial_prepare

if TYPE_CHECKING:
    from collections.abc import Callable

    from typing_extensions import TypeVar as DefaultTypeVar

    from social_core.backends.base import BaseAuth
    from social_core.strategy import BaseStrategy

    # The framework response type returned by a step to halt the pipeline. A
    # step that never returns a response has none to infer, so it is Never.
    _ResponseT = DefaultTypeVar("_ResponseT", default=Never)

_ResponseT_co = TypeVar("_ResponseT_co", covariant=True)


class PartialStep(Protocol[_ResponseT_co]):
    """A partial pipeline step, as the pipeline calls it.

    The other arguments are the pipeline's data, which the step receives by
    name, so their types aren't known statically.
    """

    @overload
    def __get__(
        self, instance: None, owner: type[Any] | None = None
    ) -> PartialStep[_ResponseT_co]: ...

    @overload
    def __get__(
        self, instance: BasePipelineStep, owner: type[Any] | None = None
    ) -> Callable[[], dict[str, Any] | _ResponseT_co]: ...

    def __get__(
        self, instance: BasePipelineStep | None, owner: type[Any] | None = None
    ) -> PartialStep[_ResponseT_co] | Callable[[], dict[str, Any] | _ResponseT_co]: ...

    @overload
    def __call__(self, step: BasePipelineStep, /) -> dict[str, Any] | _ResponseT_co: ...

    @overload
    def __call__(
        self,
        strategy: BaseStrategy[object],
        backend: BaseAuth[object],
        pipeline_index: int,
        *args: Any,
        **kwargs: Any,
    ) -> dict[str, Any] | _ResponseT_co: ...

    def __call__(self, *args: Any, **kwargs: Any) -> dict[str, Any] | _ResponseT_co: ...


class PartialStepDecorator(Protocol):
    """Decorate a pipeline step, keeping the type of responses it returns."""

    def __call__(
        self, func: Callable[..., dict[str, Any] | _ResponseT | None]
    ) -> PartialStep[_ResponseT]: ...


def _persist_partial_if_halted(
    strategy: BaseStrategy[object],
    current_partial: Any,
    out: dict[str, Any] | Any,
    save_to_session: bool,
    allow_external_resume: bool,
) -> None:
    """Persist partial state and optionally store its token when a step halts."""
    if not isinstance(out, dict):
        current_partial.data[PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME] = (
            allow_external_resume
        )
        strategy.storage.partial.store(current_partial)
        if save_to_session:
            strategy.session_set(PARTIAL_TOKEN_SESSION_NAME, current_partial.token)


def partial_step(
    save_to_session: bool, allow_external_resume: bool = False
) -> PartialStepDecorator:
    """Wraps func to behave like a partial pipeline step, any output
    that's not None or {} will be considered a response object and
    will be returned to user.

    Supports both function-based pipeline steps and ``run_authenticate`` /
    ``run_disconnect`` methods on :class:`~social_core.pipeline.base.BasePipelineStep`
    subclasses.

    The pipeline function will receive a current_partial object (and class-based
    steps receive ``self.current_partial``), which contains the partial pipeline
    data and a token that is used to identify it when it's continued, this is
    useful to build links with the token.

    The default value for this parameter is partial_token, but can be
    overridden by SOCIAL_AUTH_PARTIAL_PIPELINE_TOKEN_NAME setting.

    The token is also stored in the session under the
    PARTIAL_TOKEN_SESSION_NAME (partial_pipeline_token) key when the
    save_to_session parameter is True.

    Set allow_external_resume=True only for flows that intentionally resume
    from an external validation link, such as email validation.
    """

    # Step signatures vary, and the wrapper injects current_partial and other
    # keyword arguments, so input and output callables have different signatures.
    def decorator(
        func: Callable[..., dict[str, Any] | _ResponseT | None],
    ) -> PartialStep[_ResponseT]:
        def _run_function_step(
            strategy: BaseStrategy[object],
            backend: BaseAuth[object],
            pipeline_index: int,
            *args: Any,
            **kwargs: Any,
        ) -> dict[str, Any] | _ResponseT:
            current_partial = partial_prepare(
                strategy, backend, pipeline_index, *args, **kwargs
            )

            out = (
                func(
                    *args,
                    strategy=strategy,
                    backend=backend,
                    pipeline_index=pipeline_index,
                    current_partial=current_partial,
                    **kwargs,
                )
                or {}
            )

            _persist_partial_if_halted(
                strategy,
                current_partial,
                out,
                save_to_session,
                allow_external_resume,
            )
            return out

        def _run_class_step(
            step_obj: BasePipelineStep,
        ) -> dict[str, Any] | _ResponseT:
            if step_obj.strategy is None or step_obj.backend is None:
                raise TypeError(
                    "Partial class-based pipeline steps require strategy and backend."
                )
            # Reconstruct the pipeline kwargs expected by partial_prepare so
            # resuming the partial restores the full step context. Pass user and
            # social positionally so non-empty extra_args cannot collide with them.
            partial_kwargs = {
                **step_obj.extra_kwargs,
                "response": step_obj.response,
                "details": step_obj.details,
            }
            social = partial_kwargs.pop("social", None)
            current_partial = partial_prepare(
                step_obj.strategy,
                step_obj.backend,
                step_obj.pipeline_index,
                step_obj.user,
                social,
                *step_obj.extra_args,
                **partial_kwargs,
            )
            step_obj.current_partial = current_partial
            out = func(step_obj) or {}
            _persist_partial_if_halted(
                step_obj.strategy,
                current_partial,
                out,
                save_to_session,
                allow_external_resume,
            )
            return out

        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any] | _ResponseT:
            # Bound methods on BasePipelineStep pass only `self` positionally;
            # reject unexpected extra arguments explicitly instead of falling
            # through to the function-based step signature.
            if len(args) >= 1 and isinstance(args[0], BasePipelineStep):
                if len(args) > 1 or kwargs:
                    raise TypeError(
                        "Partial class-based pipeline step methods do not accept extra arguments."
                    )
                return _run_class_step(args[0])
            return _run_function_step(*args, **kwargs)

        return cast("PartialStep[_ResponseT]", wrapper)

    return decorator


# Backward compatible partial decorator, that stores the token in the session
partial = partial_step(save_to_session=True)
