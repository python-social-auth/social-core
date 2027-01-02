from __future__ import annotations

import unittest
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock, patch

from social_core.backends.base import BaseAuth
from social_core.backends.oauth import BaseOAuth2
from social_core.exceptions import AuthSessionError
from social_core.pipeline.base import BasePipelineStep
from social_core.pipeline.partial import partial, partial_step
from social_core.pipeline.utils import partial_store
from social_core.utils import (
    PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME,
    PARTIAL_TOKEN_SESSION_NAME,
    module_member,
    partial_pipeline_data,
)

from .models import TestPartial, TestStorage, User
from .strategy import TestStrategy

if TYPE_CHECKING:
    from typing import Never, assert_type

    from social_core.pipeline.partial import PartialStep
    from social_core.strategy import BaseStrategy


@dataclass
class HTMLResponse:
    """A framework response that, unlike a redirect, has no URL."""

    content: str


class PartialDecoratorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.mock_current_partial_token = Mock()
        self.mock_current_partial = Mock(token=self.mock_current_partial_token)
        self.mock_current_partial.data = {}

        self.mock_strategy = Mock()
        self.mock_strategy.request_data.return_value = {}
        self.mock_backend = Mock()
        self.mock_pipeline_index = Mock()
        self.mock_partial_store = Mock()
        self.mock_strategy.storage.partial.store = self.mock_partial_store

        self.mock_session_set = Mock()
        self.mock_strategy.session_set = self.mock_session_set

    def test_save_to_session(self) -> None:
        # GIVEN
        expected_response = Mock()

        @partial_step(save_to_session=True)
        def decorated_func(*args, **kwargs):
            return expected_response

        # WHEN
        with patch(
            "social_core.pipeline.partial.partial_prepare",
            return_value=self.mock_current_partial,
        ):
            response = decorated_func(
                self.mock_strategy, self.mock_backend, self.mock_pipeline_index
            )

            # THEN
            self.assertEqual(expected_response, response)

            self.assertEqual(1, self.mock_partial_store.call_count)
            self.assertEqual(
                (self.mock_current_partial,), self.mock_partial_store.call_args[0]
            )

            self.assertEqual(1, self.mock_session_set.call_count)
            self.assertEqual(
                (PARTIAL_TOKEN_SESSION_NAME, self.mock_current_partial_token),
                self.mock_session_set.call_args[0],
            )
            self.assertFalse(
                self.mock_current_partial.data[PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME]
            )

    def test_allow_external_resume(self) -> None:
        # GIVEN
        expected_response = Mock()

        @partial_step(save_to_session=True, allow_external_resume=True)
        def decorated_func(*args, **kwargs):
            return expected_response

        # WHEN
        with patch(
            "social_core.pipeline.partial.partial_prepare",
            return_value=self.mock_current_partial,
        ):
            response = decorated_func(
                self.mock_strategy, self.mock_backend, self.mock_pipeline_index
            )

            # THEN
            self.assertEqual(expected_response, response)
            self.assertTrue(
                self.mock_current_partial.data[PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME]
            )

    def test_not_to_save_to_session(self) -> None:
        # GIVEN
        expected_response = Mock()

        @partial_step(save_to_session=False)
        def decorated_func(*args, **kwargs):
            return expected_response

        # WHEN
        with patch(
            "social_core.pipeline.partial.partial_prepare",
            return_value=self.mock_current_partial,
        ):
            response = decorated_func(
                self.mock_strategy, self.mock_backend, self.mock_pipeline_index
            )

            # THEN
            self.assertEqual(expected_response, response)

            self.assertEqual(1, self.mock_partial_store.call_count)
            self.assertEqual(
                (self.mock_current_partial,), self.mock_partial_store.call_args[0]
            )

            self.assertEqual(0, self.mock_session_set.call_count)

    def test_save_to_session_by_backward_compatible_decorator(self) -> None:
        # GIVEN
        expected_response = Mock()

        @partial
        def decorated_func(*args, **kwargs):
            return expected_response

        # WHEN
        with patch(
            "social_core.pipeline.partial.partial_prepare",
            return_value=self.mock_current_partial,
        ):
            response = decorated_func(
                self.mock_strategy, self.mock_backend, self.mock_pipeline_index
            )

            # THEN
            self.assertEqual(expected_response, response)

            self.assertEqual(1, self.mock_partial_store.call_count)
            self.assertEqual(
                (self.mock_current_partial,), self.mock_partial_store.call_args[0]
            )

            self.assertEqual(1, self.mock_session_set.call_count)
            self.assertEqual(
                (PARTIAL_TOKEN_SESSION_NAME, self.mock_current_partial_token),
                self.mock_session_set.call_args[0],
            )

    def test_not_to_save_to_session_when_the_response_is_a_dict(self) -> None:
        # GIVEN
        expected_response = {"test_key": "test_value"}

        @partial_step(save_to_session=True)
        def decorated_func(*args, **kwargs):
            return expected_response

        # WHEN
        response = decorated_func(
            self.mock_strategy, self.mock_backend, self.mock_pipeline_index
        )

        # THEN
        self.assertEqual(expected_response, response)
        self.assertEqual(0, self.mock_partial_store.call_count)
        self.assertEqual(0, self.mock_session_set.call_count)

    def test_response_type_follows_strategy(self) -> None:
        # GIVEN
        expected_response = HTMLResponse("<form></form>")
        self.mock_strategy.html.return_value = expected_response

        # Type checkers verify that a step returning the strategy's response
        # type can be decorated, and that the wrapper preserves that type.
        @partial_step(save_to_session=False)
        def decorated_func(
            strategy: BaseStrategy[HTMLResponse], *args: object, **kwargs: object
        ) -> HTMLResponse | dict[str, Any]:
            return strategy.html("<form></form>")

        # WHEN
        with patch(
            "social_core.pipeline.partial.partial_prepare",
            return_value=self.mock_current_partial,
        ):
            response = decorated_func(
                self.mock_strategy, self.mock_backend, self.mock_pipeline_index
            )

        if TYPE_CHECKING:
            assert_type(decorated_func, PartialStep[HTMLResponse])
            assert_type(response, dict[str, Any] | HTMLResponse)

        # THEN
        self.assertIs(expected_response, response)
        self.assertEqual(1, self.mock_partial_store.call_count)

    def test_response_free_step_returns_dict(self) -> None:
        # GIVEN
        expected_response = {"test_key": "test_value"}

        # Without a response type to infer, the wrapper still returns a dict.
        @partial_step(save_to_session=False)
        def decorated_func(*args: object, **kwargs: object) -> dict[str, Any] | None:
            return expected_response

        # WHEN
        response = decorated_func(
            self.mock_strategy, self.mock_backend, self.mock_pipeline_index
        )

        if TYPE_CHECKING:
            assert_type(decorated_func, PartialStep[Never])
            assert_type(response, dict[str, Any])

        # THEN
        self.assertEqual(expected_response, response)
        self.assertEqual(0, self.mock_partial_store.call_count)


class PartialResumeNewResponseTestCase(unittest.TestCase):
    def test_new_response_does_not_resume_paused_pipeline(self) -> None:
        # Most callbacks do not carry the ID_KEY, so the backend has to
        # recognize its own provider response. Each case is the session of the
        # pending request, if the protocol keeps one, and the callback.
        cases: tuple[tuple[str, dict[str, Any], dict[str, str]], ...] = (
            (
                "social_core.backends.github.GithubOAuth2",
                {"github_oauth2_state_state": {"state": "state", "timestamp": 0}},
                {"code": "code", "state": "state"},
            ),
            (
                "social_core.backends.twitter.TwitterOAuth",
                {"twitterunauthorized_token_name": ["oauth_token=token"]},
                {"oauth_token": "token", "oauth_verifier": "verifier"},
            ),
            (
                "social_core.backends.twitter.TwitterOAuth",
                {},
                {"denied": "token"},
            ),
            (
                "social_core.backends.open_id.OpenIdAuth",
                {"openid_state": "state"},
                {"redirect_state": "state", "openid.mode": "id_res"},
            ),
            (
                "social_core.backends.lastfm.LastFmAuth",
                {"lastfm_state": {"state": "state", "user_id": "1"}},
                {"redirect_state": "state", "token": "token"},
            ),
            (
                "social_core.backends.discourse.DiscourseAuth",
                {"discourse_nonce": "nonce"},
                {"sso": "payload", "sig": "signature"},
            ),
            (
                "social_core.backends.google_onetap.GoogleOneTap",
                {},
                {"credential": "id-token", "g_csrf_token": "csrf"},
            ),
            (
                "social_core.backends.vk.VKIDOAuth2",
                {},
                {"payload": '{"code": "code", "state": "state"}'},
            ),
            (
                "social_core.backends.vk.VKAppOAuth2",
                {},
                {"viewer_id": "2", "auth_key": "signature"},
            ),
            (
                "social_core.backends.odnoklassniki.OdnoklassnikiApp",
                {},
                {"logged_user_id": "2", "auth_sig": "signature"},
            ),
            (
                "social_core.backends.github.GithubAppAuth",
                {},
                {"code": "code", "installation_id": "2", "setup_action": "install"},
            ),
        )
        self.addCleanup(TestPartial.reset_cache)
        self.addCleanup(User.reset_cache)
        for path, session, response in cases:
            for request_data, resumed in ((response, False), ({"answer": "42"}, True)):
                with self.subTest(backend=path, response=response, resumed=resumed):
                    user = User("foobar")
                    strategy = TestStrategy(TestStorage)
                    backend = module_member(path)(strategy)
                    saved: dict[str, Any] = {"uid": "1", "user": user}
                    if backend.ASSOCIATION_ONLY:
                        saved[backend.association_user_id_key()] = str(user.id)
                    paused = partial_store(strategy, backend, 0, **saved)
                    strategy.session_set(PARTIAL_TOKEN_SESSION_NAME, paused.token)
                    for name, value in session.items():
                        strategy.session_set(name, value)
                    strategy.set_request_data(request_data, backend)

                    result = partial_pipeline_data(backend, user)

                    self.assertEqual(result is not None, resumed)
                    self.assertEqual(
                        TestPartial.load(paused.token) is not None, resumed
                    )


class AuthenticatedPartialInitiatorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        TestPartial.reset_cache()
        User.reset_cache()
        self.addCleanup(TestPartial.reset_cache)
        self.addCleanup(User.reset_cache)
        self.strategy = TestStrategy(TestStorage)
        self.backend = BaseAuth(self.strategy)
        self.user = User("initiator")
        self.partial = partial_store(self.strategy, self.backend, 0, user=self.user)
        self.partial.kwargs[self.backend.association_user_id_key()] = str(self.user.id)
        self.strategy.session_set(PARTIAL_TOKEN_SESSION_NAME, self.partial.token)

    def test_logged_out_resumer_cannot_adopt_authenticated_partial(self) -> None:
        with self.assertRaises(AuthSessionError) as caught:
            partial_pipeline_data(self.backend)
        self.assertEqual(caught.exception.code, "user_mismatch")

    def test_original_user_can_resume(self) -> None:
        self.assertIsNotNone(partial_pipeline_data(self.backend, self.user))


class OAuth2PendingCallbackTestCase(unittest.TestCase):
    def test_list_state_uses_the_same_value_as_callback_validation(self) -> None:
        backend = BaseOAuth2(TestStrategy(TestStorage))
        state = backend.get_or_create_state()
        assert state is not None
        self.assertTrue(backend.answers_pending_request({"state": [state]}))
        self.assertFalse(backend.answers_pending_request({"state": ["other", state]}))
        self.assertFalse(backend.answers_pending_request({"state": []}))


class ClassBasedPartialStepTestCase(unittest.TestCase):
    """Verify @partial and @partial_step decorators on BasePipelineStep methods."""

    def setUp(self) -> None:
        TestPartial.reset_cache()
        User.reset_cache()
        self.addCleanup(TestPartial.reset_cache)
        self.addCleanup(User.reset_cache)
        self.strategy = TestStrategy(TestStorage)
        self.backend = BaseAuth(self.strategy)

    def test_partial_decorator_on_run_authenticate_pauses_and_resumes(self) -> None:
        """Verify @partial on run_authenticate pauses, stores state, and resumes.

        Ensures class-based steps receive self.current_partial, persist the
        token to the session on non-dict returns, and resume at the paused step.
        """
        observed_tokens: list[str] = []

        class PauseAuthStep(BasePipelineStep):
            @partial
            def run_authenticate(self) -> HTMLResponse | dict[str, Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
                assert self.current_partial is not None
                observed_tokens.append(self.current_partial.token)
                if not self.response.get("confirmed"):
                    return HTMLResponse("confirm")
                return {"step_done": True}

        def finish_step(**kwargs: Any) -> dict[str, Any]:
            return {"finished": True, "had_step_done": kwargs.get("step_done")}

        with patch(
            "social_core.backends.base.module_member",
            side_effect=[PauseAuthStep, PauseAuthStep, finish_step],
        ):
            paused_response = self.backend.pipeline(
                ["pause_step", "finish_step"],
                response={"confirmed": False},
            )
            self.assertIsInstance(paused_response, HTMLResponse)
            token = self.strategy.session_get(PARTIAL_TOKEN_SESSION_NAME)
            self.assertIsNotNone(token)
            assert token is not None
            self.assertEqual(token, observed_tokens[0])

            loaded = self.backend.strategy.storage.partial.load(token)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertFalse(loaded.data[PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME])

            resumed = partial_pipeline_data(self.backend)
            self.assertIsNotNone(resumed)
            assert resumed is not None
            resumed.kwargs["response"] = {"confirmed": True}
            final_result = self.backend.run_pipeline(
                ["pause_step", "finish_step"],
                resumed.next_step,
                *resumed.args,
                **resumed.kwargs,
            )

        self.assertIsInstance(final_result, dict)
        assert isinstance(final_result, dict)
        self.assertTrue(final_result["finished"])
        self.assertTrue(final_result["had_step_done"])

    def test_partial_step_on_run_disconnect_and_external_resume(self) -> None:
        """Verify @partial_step options work on run_disconnect methods.

        Ensures save_to_session=False and allow_external_resume=True are honored
        with pipeline_type='disconnect' when pausing a disconnect CBPS.
        """

        class PauseDisconnectStep(BasePipelineStep):
            @partial_step(save_to_session=False, allow_external_resume=True)
            def run_disconnect(self) -> HTMLResponse:  # pyright: ignore[reportIncompatibleMethodOverride]
                assert self.current_partial is not None
                return HTMLResponse(f"token={self.current_partial.token}")

        user = User("dave")
        self.strategy.set_settings({"SOCIAL_AUTH_DISCONNECT_PIPELINE": ["pause_disc"]})
        with patch(
            "social_core.backends.base.module_member",
            return_value=PauseDisconnectStep,
        ):
            response = self.backend.disconnect(user=user)

        self.assertIsInstance(response, HTMLResponse)
        assert isinstance(response, HTMLResponse)
        self.assertIsNone(self.strategy.session_get(PARTIAL_TOKEN_SESSION_NAME))
        token = response.content.split("=", maxsplit=1)[1]
        stored = TestPartial.load(token)
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertTrue(stored.data[PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME])
        self.assertEqual(stored.pipeline_type, "disconnect")

    def test_partial_dict_return_does_not_store_partial(self) -> None:
        """Verify @partial does not persist state when a CBPS returns a dict.

        Ensures continuing steps do not leave stale partial tokens in the
        session or storage when no pause response is returned.
        """

        class ContinueStep(BasePipelineStep):
            @partial
            def run_authenticate(self) -> dict[str, Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
                assert self.current_partial is not None
                return {"ok": True}

        with patch(
            "social_core.backends.base.module_member",
            return_value=ContinueStep,
        ):
            result = self.backend.run_pipeline(["continue_step"])

        self.assertIsInstance(result, dict)
        assert isinstance(result, dict)
        self.assertTrue(result["ok"])
        self.assertIsNone(self.strategy.session_get(PARTIAL_TOKEN_SESSION_NAME))
        self.assertEqual(TestPartial.cache, {})

    def test_partial_class_step_requires_strategy_and_backend(self) -> None:
        """Verify @partial raises TypeError if strategy or backend is missing.

        Ensures calling a partial-decorated CBPS method outside a pipeline
        without strategy/backend fails explicitly instead of crashing later.
        """

        class MissingContextStep(BasePipelineStep):
            @partial
            def run_authenticate(self) -> dict[str, Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
                return {}  # pragma: no cover

        step = MissingContextStep()
        with self.assertRaises(TypeError):
            step.run_authenticate()

    def test_partial_class_step_rejects_extra_call_arguments(self) -> None:
        """Verify @partial CBPS methods fail clearly when called with extra args.

        Ensures passing unexpected positional or keyword arguments raises a clear
        TypeError rather than falling through to the function-step wrapper.
        """

        class StrictStep(BasePipelineStep):
            @partial
            def run_authenticate(self) -> dict[str, Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
                return {}  # pragma: no cover

        step = StrictStep(strategy=self.strategy, backend=self.backend)
        run_authenticate: Any = step.run_authenticate
        with self.assertRaisesRegex(TypeError, "do not accept extra arguments"):
            run_authenticate("unexpected")  # pylint: disable=too-many-function-args
        with self.assertRaisesRegex(TypeError, "do not accept extra arguments"):
            run_authenticate(unexpected=True)  # pylint: disable=unexpected-keyword-arg

    def test_partial_class_step_preserves_extra_args_without_user_collision(
        self,
    ) -> None:
        """Verify @partial CBPS forwards non-empty extra_args to partial_prepare.

        Ensures positional pipeline args do not collide with the user parameter
        when reconstructing partial state.
        """

        class ExtraArgsStep(BasePipelineStep):
            @partial
            def run_authenticate(self) -> HTMLResponse:  # pyright: ignore[reportIncompatibleMethodOverride]
                assert self.current_partial is not None
                return HTMLResponse(f"token={self.current_partial.token}")

        user = User("eve")
        step = ExtraArgsStep(
            "extra_pos",
            strategy=self.strategy,
            backend=self.backend,
            user=user,
            response={"id": "1"},
            details={},
            pipeline_index=0,
        )
        response = step.run_authenticate()
        self.assertIsInstance(response, HTMLResponse)
        assert isinstance(response, HTMLResponse)
        token = response.content.split("=", maxsplit=1)[1]
        stored = TestPartial.load(token)
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertEqual(stored.args, ["extra_pos"])
