from __future__ import annotations

import unittest
from typing import Any
from unittest.mock import Mock, patch

from social_core.backends.base import BaseAuth
from social_core.pipeline.base import BasePipelineStep, PipelineStepProtocol

from .models import TestStorage, TestUserSocialAuth, User
from .strategy import Redirect, TestStrategy


class ClassBasedPipelineStepTest(unittest.TestCase):
    """Verify class-based pipeline step dispatch and backwards compatibility."""

    def setUp(self) -> None:
        User.reset_cache()
        TestUserSocialAuth.reset_cache()
        self.addCleanup(User.reset_cache)
        self.addCleanup(TestUserSocialAuth.reset_cache)
        self.strategy = TestStrategy(TestStorage)
        self.backend: BaseAuth[object] = BaseAuth(self.strategy)

    def test_authentication_step_merges_dict_and_mixes_with_functions(self) -> None:
        """Verify CBPS receives full context and merges outputs with function steps.

        Ensures existing function-based steps can seamlessly coexist with
        class-based steps in the same pipeline without changing data flow.
        """
        observed: dict[str, Any] = {}

        class CaptureStep(BasePipelineStep):
            def run_authenticate(self) -> dict[str, Any]:
                observed["strategy"] = self.strategy
                observed["backend"] = self.backend
                observed["user"] = self.user
                observed["response"] = self.response
                observed["details"] = self.details
                observed["pipeline_index"] = self.pipeline_index
                observed["extra_args"] = self.extra_args
                observed["extra_kwargs"] = self.extra_kwargs
                return {"captured": True, "role": "admin"}

        def follow_up_step(*args: Any, **kwargs: Any) -> dict[str, Any]:
            observed["follow_up_args"] = args
            observed["follow_up_role"] = kwargs.get("role")
            return {"finished": True}

        user = User("alice")
        with patch(
            "social_core.backends.base.module_member",
            side_effect=[CaptureStep, follow_up_step],
        ):
            result = self.backend.run_pipeline(
                ["capture_step", "follow_up"],
                0,
                "pos_one",
                "pos_two",
                user=user,
                response={"id": "42"},
                details={"email": "alice@example.com"},
                custom_key="custom_val",
            )

        self.assertIsInstance(result, dict)
        assert isinstance(result, dict)
        self.assertTrue(result["captured"])
        self.assertTrue(result["finished"])
        self.assertIs(observed["strategy"], self.strategy)
        self.assertIs(observed["backend"], self.backend)
        self.assertIs(observed["user"], user)
        self.assertEqual(observed["response"], {"id": "42"})
        self.assertEqual(observed["details"], {"email": "alice@example.com"})
        self.assertEqual(observed["pipeline_index"], 0)
        self.assertEqual(observed["extra_args"], ("pos_one", "pos_two"))
        self.assertEqual(observed["follow_up_args"], ("pos_one", "pos_two"))
        self.assertEqual(observed["extra_kwargs"]["custom_key"], "custom_val")
        self.assertEqual(observed["follow_up_role"], "admin")

    def test_falsy_return_continues_and_response_halts_authentication(self) -> None:
        """Verify None/falsy CBPS outputs continue while responses halt execution.

        Ensures CBPS return semantics match function-based steps so redirects or
        HTTP responses stop subsequent steps from running.
        """

        class NoOpStep(BasePipelineStep):
            def run_authenticate(self) -> None:
                return None

        class HaltStep(BasePipelineStep):
            def run_authenticate(self) -> Redirect:
                return Redirect("/halt")

        never_called = Mock()
        with patch(
            "social_core.backends.base.module_member",
            side_effect=[NoOpStep, HaltStep, never_called],
        ):
            result = self.backend.pipeline(["noop", "halt", "after"])

        self.assertIsInstance(result, Redirect)
        assert isinstance(result, Redirect)
        self.assertEqual(result.url, "/halt")
        never_called.assert_not_called()

    def test_dual_entrypoint_dispatches_authenticate_and_disconnect(self) -> None:
        """Verify a single CBPS class dispatches to run_authenticate vs run_disconnect.

        Ensures pipeline_type drives entrypoint selection so shared logic can
        live in one class across both authentication and disconnect pipelines.
        """
        calls: list[str] = []

        class DualStep(BasePipelineStep):
            def run_authenticate(self) -> dict[str, Any]:
                calls.append("authenticate")
                return {"user": self.user}

            def run_disconnect(self) -> dict[str, Any]:
                calls.append("disconnect")
                return {"disconnected": True}

        user = User("bob")
        self.strategy.set_settings({"SOCIAL_AUTH_DISCONNECT_PIPELINE": ["dual_step"]})

        with patch("social_core.backends.base.module_member", return_value=DualStep):
            auth_result = self.backend.pipeline(["dual_step"], user=user)
            disconnect_result = self.backend.disconnect(user=user)

        self.assertIs(auth_result, user)
        self.assertIsInstance(disconnect_result, dict)
        assert isinstance(disconnect_result, dict)
        self.assertTrue(disconnect_result["disconnected"])
        self.assertEqual(calls, ["authenticate", "disconnect"])

    def test_disconnect_non_dict_response_halts_pipeline(self) -> None:
        """Verify non-dict responses from run_disconnect halt the disconnect pipeline.

        Ensures disconnect confirmation or redirect flows stop remaining steps
        just like function-based disconnect steps.
        """

        class HaltDisconnectStep(BasePipelineStep):
            def run_disconnect(self) -> Redirect:
                return Redirect("/confirm-disconnect")

        never_called = Mock()
        self.strategy.set_settings(
            {"SOCIAL_AUTH_DISCONNECT_PIPELINE": ["halt_step", "after"]}
        )
        with patch(
            "social_core.backends.base.module_member",
            side_effect=[HaltDisconnectStep, never_called],
        ):
            result = self.backend.disconnect()

        self.assertIsInstance(result, Redirect)
        assert isinstance(result, Redirect)
        self.assertEqual(result.url, "/confirm-disconnect")
        never_called.assert_not_called()

    def test_unimplemented_entrypoints_raise_not_implemented_error(self) -> None:
        """Verify unimplemented run_authenticate/run_disconnect raise NotImplementedError.

        Ensures misconfigured steps wired into a pipeline whose entrypoint they
        do not implement fail loudly instead of silently no-oping.
        """

        class IncompleteStep(BasePipelineStep):
            pass

        self.strategy.set_settings({"SOCIAL_AUTH_DISCONNECT_PIPELINE": ["incomplete"]})
        with patch(
            "social_core.backends.base.module_member", return_value=IncompleteStep
        ):
            with self.assertRaises(NotImplementedError):
                self.backend.pipeline(["incomplete"])
            with self.assertRaises(NotImplementedError):
                self.backend.disconnect()

    def test_non_subclass_callable_with_run_authenticate_uses_call(self) -> None:
        """Verify callable classes not inheriting BasePipelineStep still use __call__.

        Ensures explicit inheritance is required for CBPS dispatch so existing
        callable classes with helper methods remain backwards compatible.
        """
        calls: list[str] = []

        class CallableWithHelper:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                calls.append("call")

            def run_authenticate(self) -> dict[str, Any]:
                calls.append("run_authenticate")  # pragma: no cover
                return {}  # pragma: no cover

        with patch(
            "social_core.backends.base.module_member", return_value=CallableWithHelper
        ):
            self.backend.run_pipeline(["callable_class"])

        self.assertEqual(calls, ["call"])

    def test_protocol_and_repr(self) -> None:
        """Verify PipelineStepProtocol runtime matching and BasePipelineStep.__repr__.

        Ensures structural typing works for static/runtime checks and __repr__
        provides safe, readable context even when backend or user is omitted.
        """

        class SampleStep(BasePipelineStep):
            pass

        class StructuralStep:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def run_authenticate(self) -> None:
                return None  # pragma: no cover

            def run_disconnect(self) -> None:
                return None  # pragma: no cover

        class IncompleteStructuralStep:
            def run_authenticate(self) -> None:
                return None  # pragma: no cover

        user = User("carol")
        step_instance = SampleStep(
            strategy=self.strategy, backend=self.backend, user=user
        )
        self.assertIsInstance(StructuralStep(), PipelineStepProtocol)
        self.assertNotIsInstance(IncompleteStructuralStep(), PipelineStepProtocol)
        self.assertEqual(
            repr(step_instance),
            f"<SampleStep backend={self.backend.name} user=authenticated>",
        )
        empty_step = SampleStep()
        self.assertEqual(
            repr(empty_step), "<SampleStep backend=unknown user=anonymous>"
        )
