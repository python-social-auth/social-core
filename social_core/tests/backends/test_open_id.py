# Keep this shared module cohesive for protocol regression review.
# OpenID policy, flow, PAPE, discovery, and identity regressions share one fixture.
# pylint: disable=too-many-lines
from __future__ import annotations

import copy
import time
from http.client import HTTPMessage
from io import BytesIO
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast
from unittest.mock import Mock, patch
from urllib.parse import urlencode
from urllib.request import Request

import pytest
from openid import fetchers
from openid.consumer.consumer import CancelResponse, FailureResponse, SuccessResponse
from openid.consumer.discover import DiscoveryFailure, OpenIDServiceEndpoint
from openid.extensions import ax, pape, sreg
from openid.fetchers import HTTPResponse
from openid.message import OPENID1_NS, OPENID2_NS, Message

from social_core.backends.belgiumeid import BelgiumEIDOpenId
from social_core.backends.fedora import FedoraOpenId
from social_core.backends.launchpad import LaunchpadOpenId
from social_core.backends.livejournal import LiveJournalOpenId
from social_core.backends.open_id import (
    OpenIdAuth,
    _discover_over_https,
    _fetch_over_https,
    _HTTPSCurlFetcher,
    _HTTPSDiscoveryFetcher,
    _HTTPSRedirectHandler,
    _InsecureRedirect,
    _is_https_url,
)
from social_core.backends.openinfra import OpenInfraOpenId
from social_core.backends.openstack import OpenStackOpenId
from social_core.backends.steam import SteamOpenId
from social_core.backends.suse import OpenSUSEOpenId
from social_core.backends.ubuntu import UbuntuOpenId
from social_core.backends.yandex import YandexOpenId
from social_core.exceptions import (
    AuthCanceled,
    AuthConfigurationError,
    AuthInputError,
    AuthPolicyError,
    AuthProviderError,
    AuthResponseError,
    AuthSessionError,
)
from social_core.pipeline.social_auth import social_names
from social_core.store import OpenIdSessionWrapper
from social_core.tests.backends.test_base import get_backend
from social_core.tests.exception_helpers import assert_auth_error
from social_core.tests.models import TestUserSocialAuth, User
from social_core.utils import PARTIAL_TOKEN_SESSION_NAME, partial_pipeline_result

from .base import BaseBackendTest
from .open_id import OpenIdTest, OpenIdTestFetcher

if TYPE_CHECKING:
    from social_core.strategy import HttpResponseProtocol

VERIFIED_RESPONSE_KEY = "_openid_verified_response"
BACKEND_SESSION_KEY = "_social_auth_backend"
STATE_CLOCK = "social_core.backends.open_id._state_now"
LEGACY_SESSION_ID_FIELD = "psa_session_id"
IDENTITY = "http://foobar.livejournal.com/"
DEPARTMENT = "https://example.com/attributes/department"


class OpenIdPartialTest(BaseBackendTest[OpenIdAuth]):
    backend_path = "social_core.backends.open_id.OpenIdAuth"
    expected_username = "user"

    def extra_settings(self):
        return {
            "SOCIAL_AUTH_OPENID_USERNAME_KEY": "nickname",
            "SOCIAL_AUTH_OPENID_SREG_EXTRA_DATA": [("email", "sreg_email")],
            "SOCIAL_AUTH_OPENID_AX_EXTRA_DATA": [(DEPARTMENT, "department")],
        }

    def verified_response(
        self,
        *,
        profile=True,
        signed_ax=True,
        component_names=("Foo", "Bar"),
        fullname: str | None = "Foo Bar",
        ax_fullnames=(),
        server_url="https://example.com/openid",
        claimed_id: str | None = IDENTITY,
        local_id=None,
        return_to=None,
        namespace=OPENID2_NS,
        pape_auth_time: int | None = None,
        signed_pape=True,
    ):
        endpoint = OpenIDServiceEndpoint()
        endpoint.claimed_id = claimed_id
        endpoint.local_id = local_id
        endpoint.server_url = server_url
        vars(endpoint)["display_identifier"] = "Display identifier"
        message = Message(namespace)
        message.setArg(namespace, "mode", "id_res")
        message.setArg(namespace, "return_to", return_to or self.complete_url)
        if profile:
            profile_fields = {"nickname": "user", "email": "user@example.com"}
            if fullname is not None:
                profile_fields["fullname"] = fullname
            sreg.SRegResponse(profile_fields).toMessage(message)
            attributes = ax.FetchResponse()
            for schema, value in ax_fullnames:
                attributes.addValue(schema, value)
            if component_names is not None:
                attributes.addValue(
                    "http://axschema.org/namePerson/first", component_names[0]
                )
                attributes.addValue(
                    "http://axschema.org/namePerson/last", component_names[1]
                )
            attributes.addValue(DEPARTMENT, "Engineering")
            attributes.toMessage(message)
        if pape_auth_time is not None:
            pape.Response(
                auth_time=time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime(pape_auth_time)
                )
            ).toMessage(message)
        signed_fields = [
            key
            for key in message.toPostArgs()
            if (signed_ax or not key.startswith("openid.ax."))
            and (signed_pape or not key.startswith("openid.pape."))
        ]
        return SuccessResponse(endpoint, message, signed_fields)

    def set_openid_context(
        self,
        endpoint: OpenIDServiceEndpoint,
        *,
        backend: OpenIdAuth | None = None,
    ) -> None:
        backend = backend or self.backend
        session = self.strategy.openid_session_dict("openid")
        session[OpenIdSessionWrapper.endpoint_key] = endpoint
        session[BACKEND_SESSION_KEY] = backend.name
        self.bind_callback(backend)

    def bind_callback(self, backend: OpenIdAuth | None = None) -> str:
        backend = backend or self.backend
        state = backend.create_state()
        self.strategy.set_request_data({"redirect_state": state}, backend)
        return state

    def test_full_name_only_details(self) -> None:
        details = self.backend.get_user_details(
            self.verified_response(component_names=None)
        )
        self.assertEqual(details["fullname"], "Foo Bar")
        self.assertIsNone(details["first_name"])
        self.assertIsNone(details["last_name"])
        normalized = social_names(self.backend, details)["details"]
        self.assertEqual(normalized["first_name"], "Foo")
        self.assertEqual(normalized["last_name"], "Bar")

    def test_explicit_component_names_are_preserved(self) -> None:
        details = self.backend.get_user_details(
            self.verified_response(component_names=("Given", "Surname"))
        )
        normalized = social_names(self.backend, details)["details"]
        self.assertEqual(normalized["fullname"], "Foo Bar")
        self.assertEqual(normalized["first_name"], "Given")
        self.assertEqual(normalized["last_name"], "Surname")

    def test_unavailable_names_from_extensions_are_preserved(self) -> None:
        details = self.backend.get_user_details(
            self.verified_response(fullname=None, component_names=None)
        )
        for key in ("fullname", "first_name", "last_name"):
            self.assertIsNone(details[key])
        self.assertEqual(social_names(self.backend, details)["details"], details)

    def test_explicit_blank_names_from_extensions_are_preserved(self) -> None:
        details = self.backend.get_user_details(
            self.verified_response(fullname="", component_names=("", ""))
        )
        for key in ("fullname", "first_name", "last_name"):
            self.assertEqual(details[key], "")
        self.assertEqual(social_names(self.backend, details)["details"], details)

    def test_blank_ax_alias_preserves_earlier_name(self) -> None:
        current = "http://axschema.org/namePerson"
        legacy = "http://schema.openid.net/namePerson"
        for blank in ("", " "):
            for sreg_name, ax_names in (
                ("Foo Bar", ((legacy, blank),)),
                (None, ((current, "Foo Bar"), (legacy, blank))),
                ("Foo Bar", ((current, blank), (legacy, blank))),
            ):
                with self.subTest(blank=blank, sreg=sreg_name, ax=ax_names):
                    details = self.backend.get_user_details(
                        self.verified_response(
                            fullname=sreg_name,
                            component_names=None,
                            ax_fullnames=ax_names,
                        )
                    )
                    self.assertEqual(details["fullname"], "Foo Bar")
                    normalized = social_names(self.backend, details)["details"]
                    self.assertEqual(normalized["fullname"], "Foo Bar")

    def test_ax_alias_preserves_only_supplied_blank(self) -> None:
        for schema in (
            "http://axschema.org/namePerson",
            "http://schema.openid.net/namePerson",
        ):
            with self.subTest(schema=schema):
                details = self.backend.get_user_details(
                    self.verified_response(
                        fullname=None,
                        component_names=None,
                        ax_fullnames=((schema, ""),),
                    )
                )
                self.assertEqual(details["fullname"], "")
                self.assertEqual(
                    social_names(self.backend, details)["details"], details
                )

    def test_single_name_preserves_username_fallback(self) -> None:
        with patch.object(
            self.backend, "values_from_response", return_value={"fullname": "Prince"}
        ):
            details = self.backend.get_user_details(
                self.verified_response(profile=False)
            )
        self.assertEqual(details["username"], "Prince")
        self.assertIsNone(details["first_name"])
        self.assertIsNone(details["last_name"])
        normalized = social_names(self.backend, details)["details"]
        self.assertEqual(normalized["username"], "Prince")
        self.assertEqual(normalized["first_name"], "Prince")
        self.assertIsNone(normalized["last_name"])

    def start_partial(self, response, *, early=True, user: User | None = None):
        self.pipeline_settings()
        self.set_openid_context(response.endpoint)
        if early:
            pipeline = list(self.strategy.get_pipeline(self.backend))
            pipeline.remove("social_core.tests.pipeline.ask_for_password")
            pipeline.insert(0, "social_core.tests.pipeline.ask_for_password")
            self.strategy.set_settings({"SOCIAL_AUTH_PIPELINE": pipeline})
        with patch.object(self.backend, "consumer") as consumer:
            consumer.return_value.complete.return_value = response
            result = self.backend.complete(user=user)
        consumer.return_value.complete.assert_called_once()
        return result

    def finish_partial(self, result) -> User:
        for step, value in (("password", "foobar"), ("slug", "foo-bar")):
            self.assertEqual(
                cast("HttpResponseProtocol", result).url,
                self.strategy.build_absolute_uri(f"/{step}"),
            )
            token = self.strategy.session_pop(PARTIAL_TOKEN_SESSION_NAME)
            self.strategy.session_set(step, value)
            with patch.object(
                OpenIdAuth,
                "consumer",
                side_effect=AssertionError("Must not reverify callback"),
            ):
                result = self.resume_partial_with_new_request(
                    token, {"openid.identity": "https://wrong.example/user"}
                )
        return cast("User", result)

    def assert_profile_preserved(self, *, early):
        response = self.verified_response()
        expected_details = self.backend.get_user_details(response)
        result = self.start_partial(response, early=early)
        token = cast("str", self.strategy.session_get(PARTIAL_TOKEN_SESSION_NAME))
        stored = self.strategy.storage.partial.load(token)
        assert stored is not None
        self.assertNotIn("response", stored.kwargs)
        snapshot = stored.kwargs[VERIFIED_RESPONSE_KEY]
        self.assertEqual(snapshot["endpoint"]["claimed_id"], IDENTITY)
        self.assertEqual(snapshot["signed_fields"], response.signed_fields)

        with patch.object(
            OpenIdAuth, "get_user_details", wraps=self.backend.get_user_details
        ) as details:
            user = self.finish_partial(result)

        if early:
            self.assertEqual(details.call_count, 1)
            restored_response = details.call_args.args[0]
            self.assertEqual(
                self.backend.get_user_details(restored_response), expected_details
            )
            self.assertEqual(
                restored_response.endpoint.getDisplayIdentifier(), "Display identifier"
            )
        self.assertEqual(user.username, "user")
        self.assertEqual(user.email, "user@example.com")
        self.assertEqual(user.first_name, "Foo")
        self.assertEqual(user.social[0].uid, IDENTITY)
        self.assertEqual(user.social[0].extra_data["sreg_email"], "user@example.com")
        self.assertEqual(user.social[0].extra_data["department"], "Engineering")
        self.assertEqual(user.password, "foobar")
        self.assertEqual(user.slug, "foo-bar")

    def test_partial_before_details_and_uid(self) -> None:
        self.assert_profile_preserved(early=True)

    def test_partial_after_details_and_uid(self) -> None:
        self.assert_profile_preserved(early=False)

    def test_verified_response_resume_scopes_request_data(self) -> None:
        self.start_partial(self.verified_response())
        token = self.strategy.session_get(PARTIAL_TOKEN_SESSION_NAME)
        assert isinstance(token, str)
        partial = self.strategy.partial_load(token)
        assert partial is not None
        partial.request_data = {"sentinel": "saved"}
        previous_data = self.backend.data

        def authenticate(*args, **kwargs):
            self.assertEqual(self.strategy.request_data(), {"sentinel": "saved"})
            self.assertEqual(self.backend.data, {"sentinel": "saved"})

        with patch.object(self.strategy, "authenticate", side_effect=authenticate):
            self.backend.continue_pipeline(partial)
        self.assertEqual(self.backend.data, previous_data)
        self.assertEqual(self.strategy.request_data(), self.strategy.get_request_data())

    def test_pending_association_callback_state_is_recognized(self) -> None:
        self.strategy.session_set(
            "livejournal_state", {"state": "new-callback", "user_id": "7"}
        )
        backend = LiveJournalOpenId(self.strategy, redirect_uri=self.complete_url)
        self.assertTrue(
            backend.answers_pending_request({"redirect_state": "new-callback"})
        )
        self.assertFalse(
            backend.answers_pending_request({"redirect_state": "other-callback"})
        )

    def test_fresh_livejournal_callback_does_not_resume_saved_partial(self) -> None:
        backend = LiveJournalOpenId(self.strategy, redirect_uri=self.complete_url)
        partial = self.strategy.storage.partial.prepare(
            backend.name, 0, {"args": [], "kwargs": {}}
        )
        self.strategy.storage.partial.store(partial)
        self.assertIsNotNone(self.strategy.storage.partial.load(partial.token))
        self.strategy.session_set(PARTIAL_TOKEN_SESSION_NAME, partial.token)
        self.strategy.session_set(
            "livejournal_state", {"state": "fresh-callback", "user_id": "7"}
        )
        self.strategy.set_request_data(
            {"redirect_state": "fresh-callback", "openid.mode": "id_res"}, backend
        )

        result = partial_pipeline_result(backend)

        self.assertIsNone(result.partial)

    def test_unsigned_extension_data_stays_excluded(self) -> None:
        result = self.start_partial(self.verified_response(signed_ax=False))

        user = self.finish_partial(result)

        self.assertEqual(user.email, "user@example.com")
        self.assertNotIn("department", user.social[0].extra_data)

    def test_livejournal_association_survives_partial(self) -> None:
        endpoint = "https://www.livejournal.com/openid/server.bml"
        response = self.verified_response(profile=False, server_url=endpoint)
        self.backend = LiveJournalOpenId(self.strategy, redirect_uri=self.complete_url)
        existing = User("existing")
        self.backend.prepare_auth(existing)
        # The strategy only authenticates with configured backend classes.
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_AUTHENTICATION_BACKENDS": (
                    "social_core.backends.livejournal.LiveJournalOpenId",
                )
            }
        )
        self.strategy.set_request_data(
            {"openid.mode": "id_res", "openid.op_endpoint": endpoint}, self.backend
        )
        self.strategy.openid_session_dict("openid")[
            OpenIdSessionWrapper.endpoint_key
        ] = response.endpoint
        self.strategy.openid_session_dict("openid")[BACKEND_SESSION_KEY] = (
            self.backend.name
        )
        result = self.start_partial(response, user=existing)

        user = self.finish_partial(result)

        self.assertIs(user, existing)
        self.assertEqual(user.username, "existing")
        self.assertEqual(user.social[0].uid, IDENTITY)

    def test_missing_or_malformed_snapshot_requires_restart(self) -> None:
        self.start_partial(self.verified_response())
        token = cast("str", self.strategy.session_get(PARTIAL_TOKEN_SESSION_NAME))
        stored = self.strategy.storage.partial.load(token)
        assert stored is not None
        valid = copy.deepcopy(stored.kwargs[VERIFIED_RESPONSE_KEY])
        snapshots: list[object] = [
            None,
            {},
            [],
            {**valid, "endpoint": {}},
            {**valid, "endpoint": {"claimed_id": 123}},
            {**valid, "message": []},
            {**valid, "message": {"openid.mode": ["id_res"]}},
            {**valid, "signed_fields": "openid.identity"},
            {**valid, "signed_fields": [123]},
        ]
        for snapshot in snapshots:
            with self.subTest(snapshot=snapshot):
                stored.kwargs[VERIFIED_RESPONSE_KEY] = snapshot
                with assert_auth_error(
                    self, AuthSessionError, "session_context_missing"
                ):
                    self.resume_partial_with_new_request(token)
        stored.kwargs.pop(VERIFIED_RESPONSE_KEY)
        with assert_auth_error(self, AuthSessionError, "session_context_missing"):
            self.resume_partial_with_new_request(token)

    def test_initial_failed_callbacks_are_rejected(self) -> None:
        endpoint = self.verified_response().endpoint
        for response, exception in (
            (FailureResponse(endpoint, "Invalid signature"), AuthResponseError),
            (CancelResponse(endpoint), AuthCanceled),
        ):
            with (
                self.subTest(status=response.status),
                patch.object(self.backend, "consumer") as consumer,
                patch.object(self.strategy, "authenticate") as authenticate,
                self.assertRaises(exception),
            ):
                consumer.return_value.complete.return_value = response
                self.backend.complete()
            authenticate.assert_not_called()

    def test_generic_callback_requires_initiation_state(self) -> None:
        response = self.verified_response()
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthSessionError, "session_context_missing"),
        ):
            self.backend.complete()
        authenticate.assert_not_called()

    def test_pending_generic_login_rejects_foreign_callback_state(self) -> None:
        response = self.verified_response()
        self.set_openid_context(response.endpoint)
        victim_state = self.strategy.session_get("openid_state")
        self.strategy.set_request_data(
            {"openid.mode": "id_res", "redirect_state": "attacker-state"},
            self.backend,
        )
        victim = User("victim")
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthSessionError, "state_mismatch"),
        ):
            self.backend.complete(user=victim)
        authenticate.assert_not_called()
        self.assertEqual(self.strategy.session_get("openid_state"), victim_state)
        self.assertEqual(victim.social, [])

    def test_pending_login_rejects_missing_or_orphaned_state(self) -> None:
        response = self.verified_response()
        self.set_openid_context(response.endpoint)
        state = self.strategy.session_get("openid_state")
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        self.strategy.remove_from_request_data("redirect_state")
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthInputError, "missing_parameter"),
        ):
            self.backend.complete()
        authenticate.assert_not_called()
        self.assertEqual(self.strategy.session_get("openid_state"), state)

        self.strategy.set_request_data({"redirect_state": state}, self.backend)
        self.strategy.session_pop("openid_state")
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthSessionError, "session_context_missing"),
        ):
            self.backend.complete()
        authenticate.assert_not_called()

    def test_callback_state_is_consumed_once(self) -> None:
        state = self.bind_callback()
        self.backend.validate_state()
        self.assertIsNone(self.strategy.session_get("openid_state"))
        with assert_auth_error(self, AuthSessionError, "session_context_missing"):
            self.backend.validate_state()
        self.assertEqual(self.backend.data["redirect_state"], state)

    def test_fresh_callback_state_is_accepted_within_lifetime(self) -> None:
        for age in (0, 1799, 1800):
            with self.subTest(age=age):
                with patch(STATE_CLOCK, return_value=10_000):
                    self.bind_callback()
                with patch(STATE_CLOCK, return_value=10_000 + age):
                    self.backend.validate_state()
                self.assertIsNone(self.strategy.session_get("openid_state"))

    def test_expired_callback_state_is_rejected_and_consumed(self) -> None:
        with patch(STATE_CLOCK, return_value=10_000):
            self.bind_callback()
        with (
            patch(STATE_CLOCK, return_value=10_000 + 1801),
            assert_auth_error(self, AuthSessionError, "state_mismatch"),
        ):
            self.backend.validate_state()
        self.assertIsNone(self.strategy.session_get("openid_state"))
        with assert_auth_error(self, AuthSessionError, "session_context_missing"):
            self.backend.validate_state()

    def test_callback_state_lifetime_is_configurable(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_OPENID_STATE_LIFETIME": 60})
        with patch(STATE_CLOCK, return_value=10_000):
            self.bind_callback()
        with patch(STATE_CLOCK, return_value=10_060):
            self.backend.validate_state()
        with patch(STATE_CLOCK, return_value=10_000):
            self.bind_callback()
        with (
            patch(STATE_CLOCK, return_value=10_061),
            assert_auth_error(self, AuthSessionError, "state_mismatch"),
        ):
            self.backend.validate_state()

    def test_invalid_callback_state_lifetime_is_rejected(self) -> None:
        for value in (0, -1, True, "1800", 1.5):
            with self.subTest(value=value):
                self.strategy.set_settings({"SOCIAL_AUTH_OPENID_STATE_LIFETIME": value})
                with assert_auth_error(self, AuthConfigurationError, "invalid_setting"):
                    self.backend.create_state()
                with (
                    patch.object(self.backend, "ASSOCIATION_ONLY", True),
                    assert_auth_error(self, AuthConfigurationError, "invalid_setting"),
                ):
                    self.backend.prepare_auth(User("existing"))

    def test_callback_state_requires_valid_issue_time(self) -> None:
        for issued, code in (
            (None, "session_context_missing"),
            (True, "session_context_missing"),
            ("10000", "session_context_missing"),
            (10_000.0, "session_context_missing"),
            (10_001, "state_mismatch"),
        ):
            with self.subTest(issued=issued):
                with patch(STATE_CLOCK, return_value=10_000):
                    self.bind_callback()
                    if issued is None:
                        self.strategy.session_pop("openid_state_issued")
                    else:
                        self.strategy.session_set("openid_state_issued", issued)
                    with assert_auth_error(self, AuthSessionError, code):
                        self.backend.validate_state()
                self.assertIsNone(self.strategy.session_get("openid_state"))

    def test_foreign_callback_does_not_consume_or_expire_pending_state(self) -> None:
        with patch(STATE_CLOCK, return_value=10_000):
            state = self.bind_callback()
        self.strategy.set_request_data(
            {"redirect_state": "attacker-state"}, self.backend
        )
        with (
            patch(STATE_CLOCK, return_value=10_000 + 5000),
            assert_auth_error(self, AuthSessionError, "state_mismatch"),
        ):
            self.backend.validate_state()
        self.assertEqual(self.strategy.session_get("openid_state"), state)
        self.assertEqual(self.strategy.session_get("openid_state_issued"), 10_000)

    def test_callback_state_is_single_use_after_success(self) -> None:
        with patch(STATE_CLOCK, return_value=10_000):
            self.bind_callback()
            self.backend.validate_state()
            self.assertIsNone(self.strategy.session_get("openid_state_issued"))
            with assert_auth_error(self, AuthSessionError, "session_context_missing"):
                self.backend.validate_state()

    def test_association_only_state_expires(self) -> None:
        user = User("existing")
        for age, code in ((1800, None), (1801, "state_mismatch")):
            with (
                self.subTest(age=age),
                patch.object(self.backend, "ASSOCIATION_ONLY", True),
            ):
                with patch(STATE_CLOCK, return_value=10_000):
                    self.backend.prepare_auth(user)
                state = self.backend.create_state()
                self.strategy.set_request_data({"redirect_state": state}, self.backend)
                with patch(STATE_CLOCK, return_value=10_000 + age):
                    if code:
                        with assert_auth_error(self, AuthSessionError, code):
                            self.backend.validate_state(user)
                    else:
                        self.backend.validate_state(user)
                self.assertIsNone(self.strategy.session_get("openid_state"))
                self.assertIsNone(self.strategy.session_get("openid_state_issued"))

    def test_association_only_state_is_bound_to_user(self) -> None:
        response = self.verified_response()
        user = User("existing")
        for current_user, code in (
            (None, "session_context_missing"),
            (User("other"), "user_mismatch"),
            (user, None),
        ):
            with (
                self.subTest(user=current_user),
                patch.object(self.backend, "ASSOCIATION_ONLY", True),
                patch.object(
                    self.backend, "_complete_generic_response", return_value=response
                ),
                patch.object(self.strategy, "authenticate") as authenticate,
            ):
                self.backend.prepare_auth(user)
                context = self.strategy.session_get("openid_state")
                assert isinstance(context, dict)
                self.set_openid_context(response.endpoint)
                self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
                # The prepared user-bound state is reused rather than replaced.
                self.assertEqual(self.strategy.session_get("openid_state"), context)
                self.assertEqual(self.backend.data["redirect_state"], context["state"])
                if code:
                    with assert_auth_error(self, AuthSessionError, code):
                        self.backend.complete(user=current_user)
                    authenticate.assert_not_called()
                    self.assertEqual(self.strategy.session_get("openid_state"), context)
                else:
                    self.backend.complete(user=current_user)
                    authenticate.assert_called_once()
                    self.assertIsNone(self.strategy.session_get("openid_state"))

    def test_association_only_callback_requires_prepared_state(self) -> None:
        response = self.verified_response()
        user = User("existing")
        with patch.object(self.backend, "ASSOCIATION_ONLY", True):
            with assert_auth_error(self, AuthSessionError, "session_context_missing"):
                self.backend.create_state()
            self.backend.prepare_auth(user)
            self.set_openid_context(response.endpoint)
            self.strategy.set_request_data(
                {"openid.mode": "id_res", "redirect_state": "attacker-state"},
                self.backend,
            )
            with (
                patch.object(
                    self.backend, "_complete_generic_response", return_value=response
                ),
                patch.object(self.strategy, "authenticate") as authenticate,
                assert_auth_error(self, AuthSessionError, "state_mismatch"),
            ):
                self.backend.complete(user=user)
            authenticate.assert_not_called()

    def test_generic_callback_requires_matching_backend(self) -> None:
        response = self.verified_response()
        self.set_openid_context(response.endpoint)
        self.strategy.openid_session_dict("openid")[BACKEND_SESSION_KEY] = "ubuntu"
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthSessionError, "session_context_missing"),
        ):
            self.backend.complete()
        authenticate.assert_not_called()

    def test_generic_callback_rejects_malformed_initiation_state(self) -> None:
        response = self.verified_response()
        self.strategy.session_set(
            "openid", {OpenIdSessionWrapper.endpoint_key: b"old pickle"}
        )
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch(
                "social_core.backends.open_id.Consumer.complete",
                return_value=response,
            ),
            assert_auth_error(self, AuthSessionError, "session_context_missing"),
        ):
            self.backend.complete()
        self.assertEqual(self.strategy.session_get("openid"), {})

    def test_generic_completion_clears_newly_malformed_state(self) -> None:
        response = self.verified_response()
        self.set_openid_context(response.endpoint)
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)

        def corrupt_session(*args) -> None:
            self.strategy.session_set(
                "openid", {OpenIdSessionWrapper.endpoint_key: b"old pickle"}
            )

        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(
                self.backend,
                "_validate_completed_generic_provider",
                side_effect=corrupt_session,
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
        ):
            self.backend.complete()
        self.assertEqual(self.strategy.session_get("openid"), {})
        authenticate.assert_called_once()

    def test_generic_callback_rejects_mismatched_discovery_state(self) -> None:
        cases = (
            ("server_url", "https://other.example/openid", "invalid_claim"),
            ("claimed_id", "https://other.example/user", "invalid_claim"),
            ("local_id", "https://other.example/local", "invalid_claim"),
        )
        for field, value, code in cases:
            with self.subTest(field=field):
                response = self.verified_response(local_id=IDENTITY)
                expected = copy.copy(response.endpoint)
                setattr(expected, field, value)
                self.set_openid_context(expected)
                self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
                with (
                    patch.object(
                        self.backend,
                        "_complete_generic_response",
                        return_value=response,
                    ),
                    patch.object(self.strategy, "authenticate") as authenticate,
                    assert_auth_error(self, AuthResponseError, code),
                ):
                    self.backend.complete()
                authenticate.assert_not_called()

    def test_generic_same_session_completion_succeeds(self) -> None:
        response = self.verified_response(
            claimed_id=f"{IDENTITY}#provider-fragment",
            local_id=IDENTITY,
        )
        expected = copy.copy(response.endpoint)
        expected.claimed_id = IDENTITY
        self.set_openid_context(expected)
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
        ):
            self.backend.complete()
        authenticate.assert_called_once()
        self.assertEqual(self.strategy.session_get("openid"), {})

    def test_pape_max_auth_age_requires_recent_signed_auth_time(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_OPENID_PAPE_MAX_AUTH_AGE": "300"})
        requested_at = int(time.time()) - 600
        cases = (
            (None, True, "missing_claim"),
            (requested_at, False, "missing_claim"),
            (requested_at - 301, True, "response_expired"),
            (requested_at - 300, True, None),
            (requested_at + 500, True, None),
        )
        for pape_auth_time, signed_pape, code in cases:
            with self.subTest(pape_auth_time=pape_auth_time, signed_pape=signed_pape):
                response = self.verified_response(
                    pape_auth_time=pape_auth_time, signed_pape=signed_pape
                )
                self.set_openid_context(response.endpoint)
                self.strategy.session_set("openid_pape_requested_at", requested_at)
                self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
                with (
                    patch.object(
                        self.backend,
                        "_complete_generic_response",
                        return_value=response,
                    ),
                    patch.object(self.strategy, "authenticate") as authenticate,
                ):
                    if code is None:
                        self.backend.complete()
                        authenticate.assert_called_once()
                    else:
                        with assert_auth_error(self, AuthResponseError, code):
                            self.backend.complete()
                        authenticate.assert_not_called()
                self.assertIsNone(self.strategy.session_get("openid_pape_requested_at"))

    def test_pape_max_auth_age_without_request_time_uses_now(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_OPENID_PAPE_MAX_AUTH_AGE": 300})
        now = int(time.time())
        for auth_time, code in (
            (now - 600, "response_expired"),
            (now - 60, None),
            (now + 1, None),
            (now + 2, "response_not_yet_valid"),
        ):
            with self.subTest(auth_time=auth_time):
                response = self.verified_response(pape_auth_time=auth_time)
                self.set_openid_context(response.endpoint)
                self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
                with (
                    patch("social_core.backends.open_id._pape_now", return_value=now),
                    patch.object(
                        self.backend,
                        "_complete_generic_response",
                        return_value=response,
                    ),
                    patch.object(self.strategy, "authenticate") as authenticate,
                ):
                    if code is None:
                        self.backend.complete()
                        authenticate.assert_called_once()
                    else:
                        with assert_auth_error(self, AuthResponseError, code):
                            self.backend.complete()
                        authenticate.assert_not_called()

    def test_pape_zero_max_auth_age_accepts_request_time_only(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_OPENID_PAPE_MAX_AUTH_AGE": 0})
        now = int(time.time())
        for auth_time, code in ((now, None), (now - 2, "response_expired")):
            with self.subTest(auth_time=auth_time):
                response = self.verified_response(pape_auth_time=auth_time)
                self.set_openid_context(response.endpoint)
                self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
                with (
                    patch("social_core.backends.open_id._pape_now", return_value=now),
                    patch.object(
                        self.backend,
                        "_complete_generic_response",
                        return_value=response,
                    ),
                    patch.object(self.strategy, "authenticate") as authenticate,
                ):
                    if code is None:
                        self.backend.complete()
                        authenticate.assert_called_once()
                    else:
                        with assert_auth_error(self, AuthResponseError, code):
                            self.backend.complete()
                        authenticate.assert_not_called()

    def test_pape_future_auth_time_uses_configured_leeway(self) -> None:
        now = int(time.time())
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_OPENID_PAPE_MAX_AUTH_AGE": 300,
                "SOCIAL_AUTH_OPENID_PAPE_AUTH_TIME_LEEWAY": 10,
            }
        )
        for auth_time, code in ((now + 5, None), (now + 20, "response_not_yet_valid")):
            with self.subTest(auth_time=auth_time):
                response = self.verified_response(pape_auth_time=auth_time)
                self.strategy.session_set("openid_pape_requested_at", now)
                if code is None:
                    with patch(
                        "social_core.backends.open_id._pape_now", return_value=now
                    ):
                        self.backend.validate_pape_auth_time(response)
                else:
                    with (
                        patch(
                            "social_core.backends.open_id._pape_now", return_value=now
                        ),
                        assert_auth_error(self, AuthResponseError, code),
                    ):
                        self.backend.validate_pape_auth_time(response)

    def test_pape_rejects_malformed_auth_time_and_invalid_leeway(self) -> None:
        now = int(time.time())
        response = self.verified_response(pape_auth_time=now)
        self.strategy.set_settings({"SOCIAL_AUTH_OPENID_PAPE_MAX_AUTH_AGE": 300})
        pape.Response(auth_time="2026-99-99T00:00:00Z").toMessage(response.message)
        self.strategy.session_set("openid_pape_requested_at", now)
        with assert_auth_error(self, AuthResponseError, "invalid_claim"):
            self.backend.validate_pape_auth_time(response)

        response = self.verified_response(pape_auth_time=now)
        for leeway in (-1, True, "invalid"):
            with self.subTest(leeway=leeway):
                self.strategy.set_settings(
                    {"SOCIAL_AUTH_OPENID_PAPE_AUTH_TIME_LEEWAY": leeway}
                )
                self.strategy.session_set("openid_pape_requested_at", now)
                with assert_auth_error(self, AuthConfigurationError, "invalid_setting"):
                    self.backend.validate_pape_auth_time(response)

    def test_invalid_pape_max_auth_age_fails_closed(self) -> None:
        for value in ("invalid", -1, True):
            with self.subTest(value=value):
                self.strategy.set_settings(
                    {"SOCIAL_AUTH_OPENID_PAPE_MAX_AUTH_AGE": value}
                )
                with assert_auth_error(self, AuthConfigurationError, "invalid_setting"):
                    self.backend.pape_max_auth_age()

    def test_openstack_family_requests_pape_when_max_age_enabled(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_OPENID_PAPE_MAX_AUTH_AGE": 30})
        for backend_class in (OpenStackOpenId, OpenInfraOpenId):
            with self.subTest(backend=backend_class.name):
                backend = backend_class(self.strategy)
                request = Mock()
                with (
                    patch.object(backend, "openid_request", return_value=request),
                    patch("social_core.backends.open_id._pape_now", return_value=1000),
                ):
                    backend.setup_request()
                self.assertEqual(
                    self.strategy.session_get(f"{backend.name}_pape_requested_at"),
                    1000,
                )
                self.assertEqual(request.addExtension.call_count, 2)

    def test_pape_auth_time_is_ignored_without_max_auth_age(self) -> None:
        response = self.verified_response(pape_auth_time=int(time.time()) - 86400)
        self.set_openid_context(response.endpoint)
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
        ):
            self.backend.complete()
        authenticate.assert_called_once()

    def test_generic_callback_does_not_use_unsigned_session_id(self) -> None:
        response = self.verified_response()
        self.strategy.set_request_data(
            {
                "openid.mode": "id_res",
                LEGACY_SESSION_ID_FIELD: "attacker-session",
            },
            self.backend,
        )
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.backend.complete()

    def test_generic_callback_requires_signed_return_to(self) -> None:
        response = self.verified_response()
        response.signed_fields.remove("openid.return_to")
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.backend.complete()

    def test_generic_callback_rejects_malformed_return_to(self) -> None:
        response = self.verified_response(return_to="https://[invalid")
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.backend.complete()

    def test_generic_callback_rejects_mismatched_session_id(self) -> None:
        response = self.verified_response(
            return_to=f"{self.complete_url}?psa_session_id=initiating-session"
        )
        self.strategy.set_request_data(
            {
                "openid.mode": "id_res",
                LEGACY_SESSION_ID_FIELD: "other-session",
            },
            self.backend,
        )
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.backend.complete()

    def test_generic_callback_rejects_duplicate_signed_session_id(self) -> None:
        response = self.verified_response(
            return_to=(
                f"{self.complete_url}?psa_session_id=first&psa_session_id=second"
            )
        )
        self.strategy.set_request_data(
            {
                "openid.mode": "id_res",
                LEGACY_SESSION_ID_FIELD: "first",
            },
            self.backend,
        )
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.backend.complete()

    def test_signed_session_id_cannot_select_attacker_session(self) -> None:
        response = self.verified_response(
            return_to=f"{self.complete_url}?psa_session_id=initiating-session"
        )
        self.set_openid_context(response.endpoint)
        self.strategy.set_request_data(
            {
                "openid.mode": "id_res",
                LEGACY_SESSION_ID_FIELD: "initiating-session",
                "redirect_state": self.strategy.session_get("openid_state"),
            },
            self.backend,
        )
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.backend.complete()
        authenticate.assert_not_called()

    def test_generic_attacker_response_cannot_use_victim_session(self) -> None:
        expected = self.verified_response(server_url="https://victim.example/openid")
        self.set_openid_context(expected.endpoint)
        response = self.verified_response(
            server_url="https://attacker.example/openid",
            claimed_id="https://attacker.example/id/mallory",
        )
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        victim = User("victim")
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.backend.complete(user=victim)
        authenticate.assert_not_called()

    def test_generic_op_identifier_completion_succeeds(self) -> None:
        response = self.verified_response(
            server_url="https://provider.example/openid",
            claimed_id="https://provider.example/id/user",
        )
        expected = copy.copy(response.endpoint)
        expected.claimed_id = None
        expected.local_id = None
        expected.type_uris = ["http://specs.openid.net/auth/2.0/server"]
        self.set_openid_context(expected)
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
        ):
            self.backend.complete()
        authenticate.assert_called_once()

    def test_generic_op_identifier_requires_claimed_identity(self) -> None:
        response = self.verified_response(claimed_id=None)
        expected = copy.copy(response.endpoint)
        expected.type_uris = ["http://specs.openid.net/auth/2.0/server"]
        self.set_openid_context(expected)
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.backend.complete()
        authenticate.assert_not_called()

    def bound_backend(
        self,
        *,
        expected_endpoint="https://login.ubuntu.com/+openid",
        callback_endpoint="https://login.ubuntu.com/+openid",
        openid2=True,
    ) -> UbuntuOpenId:
        backend = UbuntuOpenId(self.strategy, redirect_uri=self.complete_url)
        self.strategy.set_request_data(
            {
                "openid.mode": "id_res",
                "openid.op_endpoint": callback_endpoint,
                **({"openid.ns": OPENID2_NS} if openid2 else {}),
            },
            backend,
        )
        endpoint = OpenIDServiceEndpoint()
        endpoint.server_url = expected_endpoint
        self.strategy.openid_session_dict("openid")[
            OpenIdSessionWrapper.endpoint_key
        ] = endpoint
        self.strategy.openid_session_dict("openid")[BACKEND_SESSION_KEY] = backend.name
        self.bind_callback(backend)
        return backend

    def test_fixed_provider_backends_require_binding(self) -> None:
        for backend_class in (
            UbuntuOpenId,
            OpenSUSEOpenId,
            YandexOpenId,
            LaunchpadOpenId,
            FedoraOpenId,
            BelgiumEIDOpenId,
            OpenStackOpenId,
            OpenInfraOpenId,
            LiveJournalOpenId,
            SteamOpenId,
        ):
            with self.subTest(backend=backend_class.name):
                backend = backend_class(self.strategy, redirect_uri=self.complete_url)
                self.assertTrue(backend.requires_openid_provider_binding())
        self.assertFalse(self.backend.requires_openid_provider_binding())

    def test_fixed_provider_rejects_callback_without_initiation(self) -> None:
        backend = UbuntuOpenId(self.strategy, redirect_uri=self.complete_url)
        self.strategy.set_request_data(
            {
                "openid.mode": "id_res",
                "openid.op_endpoint": "https://login.ubuntu.com/+openid",
            },
            backend,
        )
        with (
            patch.object(backend, "consumer") as consumer,
            assert_auth_error(self, AuthSessionError, "session_context_missing"),
        ):
            backend.complete()
        consumer.assert_not_called()

    def test_fixed_provider_rejects_insecure_saved_endpoint(self) -> None:
        backend = self.bound_backend(
            expected_endpoint="http://login.ubuntu.com/+openid",
            callback_endpoint="http://login.ubuntu.com/+openid",
        )
        with (
            patch.object(backend, "consumer") as consumer,
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            backend.complete()
        consumer.assert_not_called()

    def test_fixed_provider_rejects_untrusted_callback_before_completion(self) -> None:
        for callback_endpoint, code in (
            ("https://attacker.example/openid", "invalid_claim"),
            ("http://login.ubuntu.com/+openid", "invalid_claim"),
            ("", "missing_claim"),
        ):
            with self.subTest(callback_endpoint=callback_endpoint):
                backend = self.bound_backend(callback_endpoint=callback_endpoint)
                with (
                    patch.object(backend, "consumer") as consumer,
                    assert_auth_error(self, AuthResponseError, code),
                ):
                    backend.complete()
                consumer.assert_not_called()

    def test_fixed_provider_rechecks_verified_endpoint(self) -> None:
        backend = self.bound_backend()
        response = self.verified_response(server_url="https://attacker.example/openid")
        with (
            patch.object(backend, "consumer") as consumer,
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            consumer.return_value.complete.return_value = response
            backend.complete()
        consumer.return_value.complete.assert_called_once()
        authenticate.assert_not_called()

    def test_fixed_provider_rejects_generic_initiation_state(self) -> None:
        endpoint = "https://login.ubuntu.com/+openid"
        backend = self.bound_backend(expected_endpoint=endpoint)
        self.strategy.openid_session_dict("openid")[BACKEND_SESSION_KEY] = "openid"
        with (
            patch.object(backend, "consumer") as consumer,
            assert_auth_error(self, AuthSessionError, "session_context_missing"),
        ):
            backend.complete()
        consumer.assert_not_called()

    def test_fixed_provider_accepts_openid1_without_op_endpoint(self) -> None:
        endpoint = "https://login.ubuntu.com/+openid"
        backend = self.bound_backend(
            expected_endpoint=endpoint,
            callback_endpoint="",
            openid2=False,
        )
        response = self.verified_response(
            server_url=endpoint,
            namespace=OPENID1_NS,
        )
        with (
            patch.object(backend, "consumer") as consumer,
            patch.object(self.strategy, "authenticate") as authenticate,
        ):
            consumer.return_value.complete.return_value = response
            backend.complete()
        authenticate.assert_called_once()

    def test_fixed_provider_accepts_matching_verified_endpoint(self) -> None:
        endpoint = "https://login.ubuntu.com/+openid"
        backend = self.bound_backend(expected_endpoint=endpoint)
        response = self.verified_response(server_url=endpoint)
        with (
            patch.object(backend, "consumer") as consumer,
            patch.object(self.strategy, "authenticate") as authenticate,
        ):
            consumer.return_value.complete.return_value = response
            backend.complete()
        authenticate.assert_called_once()

    def test_fixed_provider_rejects_signed_session_selection(self) -> None:
        endpoint = "https://login.ubuntu.com/+openid"
        backend = self.bound_backend(expected_endpoint=endpoint)
        state = self.strategy.session_get("ubuntu_state")
        self.strategy.set_request_data(
            {
                "openid.mode": "id_res",
                "openid.ns": OPENID2_NS,
                "openid.op_endpoint": endpoint,
                "redirect_state": state,
                LEGACY_SESSION_ID_FIELD: "attacker-session",
            },
            backend,
        )
        response = self.verified_response(
            server_url=endpoint,
            return_to=f"{self.complete_url}?psa_session_id=attacker-session",
        )
        with (
            patch.object(backend, "consumer") as consumer,
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            consumer.return_value.complete.return_value = response
            backend.complete()
        authenticate.assert_not_called()
        self.assertEqual(self.strategy.session_get("ubuntu_state"), state)

    def test_fixed_provider_rejects_foreign_state_at_same_endpoint(self) -> None:
        endpoint = "https://login.ubuntu.com/+openid"
        backend = self.bound_backend(expected_endpoint=endpoint)
        victim_state = self.strategy.session_get("ubuntu_state")
        self.strategy.set_request_data({"redirect_state": "attacker-state"}, backend)
        response = self.verified_response(server_url=endpoint)
        with (
            patch.object(backend, "consumer") as consumer,
            patch.object(self.strategy, "authenticate") as authenticate,
            assert_auth_error(self, AuthSessionError, "state_mismatch"),
        ):
            consumer.return_value.complete.return_value = response
            backend.complete(user=User("victim"))
        authenticate.assert_not_called()
        self.assertEqual(self.strategy.session_get("ubuntu_state"), victim_state)

    def test_fixed_provider_cancel_does_not_require_initiation(self) -> None:
        backend = UbuntuOpenId(self.strategy, redirect_uri=self.complete_url)
        self.strategy.set_request_data({"openid.mode": "cancel"}, backend)
        endpoint = OpenIDServiceEndpoint()
        with (
            patch.object(backend, "consumer") as consumer,
            assert_auth_error(self, AuthCanceled, "authorization_declined"),
        ):
            consumer.return_value.complete.return_value = CancelResponse(endpoint)
            backend.complete()
        consumer.return_value.complete.assert_called_once()

    def test_fixed_provider_requires_secure_discovery(self) -> None:
        backend = UbuntuOpenId(self.strategy, redirect_uri=self.complete_url)
        for server_url, code in (
            (None, "malformed_response"),
            ("http://login.ubuntu.com/+openid", "tls_error"),
        ):
            with (
                self.subTest(server_url=server_url),
                patch.object(backend, "consumer") as consumer,
                assert_auth_error(self, AuthProviderError, code),
            ):
                consumer.return_value.begin.return_value = SimpleNamespace(
                    endpoint=SimpleNamespace(server_url=server_url)
                )
                backend.openid_request()
            self.assertEqual(self.strategy.session_get("openid"), {})

    def test_generic_discovery_requires_web_endpoint(self) -> None:
        self.strategy.set_request_data(
            {"openid_identifier": "https://example.com/user"}, self.backend
        )
        for server_url in (
            None,
            "javascript:alert(document.domain)//",
            "data:text/html,content",
            "//example.com/openid",
            "https:openid",
            "https://user@example.com/openid",
            "https://[",
            "https://example.com\\@evil.example/openid",
            "https://example.com/openid\tunsafe",
        ):
            with (
                self.subTest(server_url=server_url),
                patch.object(self.backend, "consumer") as consumer,
                assert_auth_error(self, AuthProviderError, "malformed_response"),
            ):
                consumer.return_value.begin.return_value = SimpleNamespace(
                    endpoint=SimpleNamespace(server_url=server_url)
                )
                self.backend.openid_request()
            self.assertEqual(self.strategy.session_get("openid"), {})

        # The generic backend follows user-selected discovery, so a cleartext
        # provider endpoint is still accepted.
        with patch.object(self.backend, "consumer") as consumer:
            consumer.return_value.begin.return_value = SimpleNamespace(
                endpoint=SimpleNamespace(server_url="http://example.com/openid")
            )
            self.backend.openid_request()
        self.assertEqual(
            self.strategy.openid_session_dict("openid")[BACKEND_SESSION_KEY], "openid"
        )

    def test_fixed_provider_requires_secure_configured_url(self) -> None:
        class InsecureOpenId(OpenIdAuth):
            URL = "http://provider.example/openid"

        backend = InsecureOpenId(self.strategy, redirect_uri=self.complete_url)
        with (
            patch.object(backend, "consumer") as consumer,
            assert_auth_error(self, AuthConfigurationError, "invalid_setting"),
        ):
            backend.openid_request()
        consumer.assert_not_called()

    def test_selected_provider_email_cannot_satisfy_allowlists(self) -> None:
        details = {"email": "user@example.com"}
        fixed_backends = (
            UbuntuOpenId(self.strategy),
            LiveJournalOpenId(self.strategy),
        )
        self.assertTrue(self.backend.auth_allowed(None, details))
        for name, value in (
            ("WHITELISTED_EMAILS", ["user@example.com"]),
            ("WHITELISTED_DOMAINS", ["example.com"]),
        ):
            with self.subTest(setting=name):
                self.strategy.set_settings({f"SOCIAL_AUTH_{name}": value})
                self.assertFalse(self.backend.auth_allowed(None, details))
                for backend in fixed_backends:
                    self.assertTrue(backend.auth_allowed(None, details))
                self.strategy.set_settings({f"SOCIAL_AUTH_{name}": []})
        self.assertEqual(details, {"email": "user@example.com"})

    def test_selected_provider_login_denied_with_domain_allowlist(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_WHITELISTED_DOMAINS": ["example.com"]})
        response = self.verified_response()
        self.set_openid_context(response.endpoint)
        self.strategy.set_request_data({"openid.mode": "id_res"}, self.backend)
        with (
            patch.object(
                self.backend, "_complete_generic_response", return_value=response
            ),
            assert_auth_error(self, AuthPolicyError, "authentication_disallowed"),
        ):
            self.backend.complete()
        self.assertEqual(User.cache, {})

    def test_fixed_provider_login_allowed_with_domain_allowlist(self) -> None:
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_AUTHENTICATION_BACKENDS": (
                    "social_core.backends.ubuntu.UbuntuOpenId",
                ),
                "SOCIAL_AUTH_WHITELISTED_DOMAINS": ["example.com"],
            }
        )
        endpoint = "https://login.ubuntu.com/+openid"
        backend = self.bound_backend(expected_endpoint=endpoint)
        response = self.verified_response(
            server_url=endpoint, claimed_id="https://login.ubuntu.com/+id/foobar"
        )
        with patch.object(backend, "consumer") as consumer:
            consumer.return_value.complete.return_value = response
            user = backend.complete()
        self.assertEqual(cast("User", user).email, "user@example.com")

    def test_fixed_provider_discovery_stays_on_https(self) -> None:
        journal = "https://foobar.livejournal.com/"
        moved = "https://foobar.livejournal.com/profile"
        secure = "https://foobar.livejournal.com/data/yadis"
        insecure = "http://foobar.livejournal.com/data/yadis"
        endpoint = "https://www.livejournal.com/openid/server.bml"
        xrds = f"""<xrds:XRDS xmlns:xrds="xri://$xrds" xmlns="xri://$xrd*($v*2.0)">
            <XRD><Service priority="0">
                <Type>http://specs.openid.net/auth/2.0/signon</Type>
                <URI>{endpoint}</URI>
            </Service></XRD>
        </xrds:XRDS>"""

        def page(url: str, **headers: str) -> HTTPResponse:
            return HTTPResponse(url, 200, headers, "<html></html>")

        def document(url: str) -> HTTPResponse:
            return HTTPResponse(
                url, 200, {"content-type": "application/xrds+xml"}, xrds
            )

        def page_fetcher(pages, requested):
            def fetch(url, body=None, headers=None):
                requested.append(url)
                return pages[url]

            return fetch

        for name, pages, fetched, code in (
            (
                "HTTPS throughout",
                {
                    journal: page(journal, **{"x-xrds-location": secure}),
                    secure: document(secure),
                },
                [journal, secure],
                None,
            ),
            (
                "identifier redirected over HTTPS",
                {
                    journal: page(moved, **{"x-xrds-location": secure}),
                    secure: document(secure),
                },
                [journal, secure],
                None,
            ),
            (
                "cleartext Yadis location",
                {journal: page(journal, **{"x-xrds-location": insecure})},
                [journal],
                "tls_error",
            ),
            (
                "cleartext Yadis location in the page",
                {
                    journal: HTTPResponse(
                        journal,
                        200,
                        {"content-type": "text/html"},
                        '<html><head><meta http-equiv="X-XRDS-Location" '
                        f'content="{insecure}"></head></html>',
                    )
                },
                [journal],
                "tls_error",
            ),
            (
                "identifier redirected to cleartext",
                {journal: document("http://foobar.livejournal.com/")},
                [journal],
                "tls_error",
            ),
            (
                "Yadis document redirected to cleartext",
                {
                    journal: page(journal, **{"x-xrds-location": secure}),
                    secure: document(insecure),
                },
                [journal, secure],
                "tls_error",
            ),
            (
                # A redirected XRDS must not be accepted as the original.
                "Yadis document redirected",
                {
                    journal: page(journal, **{"x-xrds-location": secure}),
                    secure: document("https://attacker.example/xrds"),
                },
                [journal, secure],
                "tls_error",
            ),
        ):
            requested: list[str] = []

            backend = LiveJournalOpenId(self.strategy, redirect_uri=self.complete_url)
            self.strategy.session_set("openid", {})
            self.strategy.set_request_data({"openid_lj_user": "foobar"}, backend)
            with (
                self.subTest(name),
                patch(
                    "social_core.backends.open_id._HTTPSDiscoveryFetcher.fetch",
                    side_effect=page_fetcher(pages, requested),
                ),
                patch(
                    "openid.consumer.consumer.Consumer.beginWithoutDiscovery",
                    side_effect=lambda service, _: SimpleNamespace(endpoint=service),
                ),
            ):
                if code is None:
                    request = backend.openid_request()
                    self.assertEqual(request.endpoint.server_url, endpoint)
                    self.assertEqual(
                        request.endpoint.claimed_id, pages[journal].final_url
                    )
                else:
                    with assert_auth_error(self, AuthProviderError, code):
                        backend.openid_request()
                self.assertEqual(requested, fetched)

    def test_fixed_provider_callback_discovery_stays_on_https(self) -> None:
        endpoint = "https://login.ubuntu.com/+openid"
        identity = "https://login.ubuntu.com/+id/foobar"
        backend = self.bound_backend(expected_endpoint=endpoint)
        return_to = backend.get_return_to()
        with patch(
            "social_core.backends.open_id._HTTPSDiscoveryFetcher.fetch",
            return_value=HTTPResponse(
                identity,
                200,
                {"x-xrds-location": "http://login.ubuntu.com/+id/foobar/+xrds"},
                "<html></html>",
            ),
        ) as fetch:
            response = backend.consumer().complete(
                {
                    "openid.ns": OPENID2_NS,
                    "openid.mode": "id_res",
                    "openid.op_endpoint": endpoint,
                    "openid.claimed_id": identity,
                    "openid.identity": identity,
                    "openid.return_to": return_to,
                    "openid.response_nonce": "2026-01-01T00:00:00Zunique",
                    "openid.assoc_handle": "handle",
                    "openid.signed": "op_endpoint,claimed_id,identity,return_to,"
                    "response_nonce,assoc_handle",
                    "openid.sig": "signature",
                },
                return_to,
            )
        self.assertIsInstance(response, FailureResponse)
        self.assertIn("insecure URL", str(response.message))
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [identity])

    def test_fixed_provider_rejects_cleartext_redirect_before_fetching_it(self) -> None:
        # A final HTTPS URL would be too late to notice this intermediate hop.
        handler = _HTTPSRedirectHandler()
        request = Request("https://trusted.example/openid")
        headers = HTTPMessage()
        next_request = handler.redirect_request(
            request,
            BytesIO(),
            302,
            "Found",
            headers,
            "https://trusted.example/discovery",
        )
        assert next_request is not None
        with self.assertRaises(_InsecureRedirect):
            handler.redirect_request(
                next_request,
                BytesIO(),
                302,
                "Found",
                headers,
                "http://attacker.example/discovery",
            )

    def test_curl_discovery_rejects_cleartext_redirect_before_fetch(self) -> None:
        # The library exposes redirect validation only through this hook.
        # pylint: disable=protected-access
        fetcher = object.__new__(_HTTPSCurlFetcher)
        self.assertTrue(fetcher._checkURL("https://trusted.example/discovery"))
        with self.assertRaises(_InsecureRedirect):
            fetcher._checkURL("http://attacker.example/discovery")

    def test_discovery_network_error_is_structured(self) -> None:
        with (
            patch(
                "openid.fetchers.getDefaultFetcher",
                return_value=object.__new__(fetchers.Urllib2Fetcher),
            ),
            patch.object(_HTTPSDiscoveryFetcher, "fetch", side_effect=OSError("down")),
            self.assertRaises(DiscoveryFailure),
        ):
            _fetch_over_https("https://trusted.example/discovery")

    def test_discovery_rejects_ambiguous_https_urls(self) -> None:
        for url in (
            "https://trusted.example:invalid/openid",
            "https://trusted.example\\@attacker.example/openid",
            "https://trusted.example\n.evil/openid",
        ):
            with self.subTest(url=url):
                self.assertFalse(_is_https_url(url))

    def test_discovery_rejects_cleartext_redirect_and_bad_status(self) -> None:
        url = "https://trusted.example/discovery"
        fetcher = OpenIdTestFetcher()
        for error in (
            _InsecureRedirect("http://attacker.example/"),
            fetchers.HTTPFetchingError(_InsecureRedirect("http://attacker.example/")),
        ):
            with (
                self.subTest(error=type(error)),
                patch("openid.fetchers.getDefaultFetcher", return_value=fetcher),
                patch("openid.fetchers.fetch", side_effect=error),
                self.assertRaises(DiscoveryFailure),
            ):
                _fetch_over_https(url)
        with (
            patch("openid.fetchers.getDefaultFetcher", return_value=fetcher),
            patch(
                "openid.fetchers.fetch",
                return_value=HTTPResponse(url, 302, {}, "redirect"),
            ),
            self.assertRaises(DiscoveryFailure),
        ):
            _fetch_over_https(url)

    def test_fixed_discovery_rejects_cleartext_identifier(self) -> None:
        with self.assertRaises(DiscoveryFailure):
            _discover_over_https("http://trusted.example/openid")

    def test_default_curl_fetcher_uses_https_guard(self) -> None:
        current = object.__new__(fetchers.CurlHTTPFetcher)
        url = "https://trusted.example/discovery"
        response = HTTPResponse(
            final_url=url,
            status=200,
            headers={},
            body="ok",
        )
        with (
            patch("openid.fetchers.getDefaultFetcher", return_value=current),
            patch("openid.fetchers.pycurl"),
            patch.object(_HTTPSCurlFetcher, "fetch", return_value=response) as fetch,
        ):
            self.assertIs(_fetch_over_https(url), response)
        fetch.assert_called_once()

    def test_httplib2_discovery_fails_closed(self) -> None:
        with (
            patch(
                "openid.fetchers.getDefaultFetcher",
                return_value=object.__new__(fetchers.HTTPLib2Fetcher),
            ),
            patch("openid.fetchers.fetch") as fetch,
            self.assertRaises(DiscoveryFailure),
        ):
            _fetch_over_https("https://trusted.example/discovery")
        fetch.assert_not_called()

    def test_empty_discovery_final_url_is_rejected(self) -> None:
        url = "https://trusted.example/discovery"
        test_fetcher = OpenIdTestFetcher()
        test_fetcher.add_response("GET", url, body="ok", final_url="")
        with (
            patch("openid.fetchers.getDefaultFetcher", return_value=test_fetcher),
            patch("openid.fetchers.fetch", side_effect=test_fetcher.fetch),
            self.assertRaises(DiscoveryFailure),
        ):
            _fetch_over_https(url)

    def test_fixed_provider_ignores_discovery_saved_in_session(self) -> None:
        journal = "https://foobar.livejournal.com"
        endpoint = "https://www.livejournal.com/openid/server.bml"

        def xrds(*urls: str) -> str:
            services = "".join(
                "<Service><Type>http://specs.openid.net/auth/2.0/signon</Type>"
                f"<URI>{url}</URI></Service>"
                for url in urls
            )
            return (
                '<xrds:XRDS xmlns:xrds="xri://$xrds" xmlns="xri://$xrd*($v*2.0)">'
                f"<XRD>{services}</XRD></xrds:XRDS>"
            )

        def begin(backend, data, document):
            self.strategy.set_request_data(data, backend)
            fetched = HTTPResponse(
                f"{journal}/",
                200,
                {"content-type": "application/xrds+xml"},
                document,
            )
            with (
                patch("openid.fetchers.fetch", return_value=fetched),
                patch(
                    "social_core.backends.open_id._HTTPSDiscoveryFetcher.fetch",
                    return_value=fetched,
                ),
                patch(
                    "openid.consumer.consumer.Consumer.beginWithoutDiscovery",
                    side_effect=lambda service, _: SimpleNamespace(endpoint=service),
                ),
            ):
                return backend.openid_request().endpoint.server_url

        # The visitor's provider leaves untried services for the same URL.
        evil = [f"https://evil.example/{number}" for number in range(3)]
        selected = begin(self.backend, {"openid_identifier": journal}, xrds(*evil))
        self.assertIn(selected, evil)
        saved = self.strategy.session_get("openid")
        assert isinstance(saved, dict)
        backend = LiveJournalOpenId(self.strategy, redirect_uri=self.complete_url)
        # Nor are they trusted when the session says this backend saved them.
        for saved_by in (self.backend.name, backend.name):
            with self.subTest(saved_by=saved_by):
                self.strategy.session_set(
                    "openid", {**saved, BACKEND_SESSION_KEY: saved_by}
                )
                fixed = begin(backend, {"openid_lj_user": "foobar"}, xrds(endpoint))
                self.assertEqual(fixed, endpoint)
                session = self.strategy.openid_session_dict("openid")
                self.assertEqual(len(session[OpenIdSessionWrapper.manager_key]), 0)

    def test_selected_provider_discovery_is_unchanged(self) -> None:
        self.strategy.set_request_data({"openid_identifier": IDENTITY}, self.backend)
        with (
            patch(
                "openid.consumer.consumer.Consumer._discover",
                return_value=(IDENTITY, []),
            ) as discover,
            assert_auth_error(self, AuthProviderError, "http_error"),
        ):
            self.backend.openid_request()
        discover.assert_called_once_with(IDENTITY)


class UbuntuForeignProviderTest(OpenIdTest):
    backend_path = "social_core.backends.ubuntu.UbuntuOpenId"
    expected_username = "alice"
    discovery_body = """<?xml version="1.0" encoding="UTF-8"?>
<xrds:XRDS xmlns:xrds="xri://$xrds" xmlns="xri://$xrd*($v*2.0)">
    <XRD>
        <Service priority="0">
            <Type>http://specs.openid.net/auth/2.0/server</Type>
            <URI>https://login.ubuntu.com/+openid</URI>
        </Service>
    </XRD>
</xrds:XRDS>"""
    server_response = urlencode(
        {
            "openid.ns": OPENID2_NS,
            "openid.mode": "id_res",
            "openid.op_endpoint": "https://attacker.example/openid",
            "openid.claimed_id": "https://attacker.example/id/mallory",
            "openid.identity": "https://attacker.example/id/mallory",
            "openid.sreg.nickname": "alice",
        }
    )

    def openid_url(self) -> str:
        return f"{super().openid_url()}/"

    def test_foreign_provider_cannot_migrate_legacy_association(self) -> None:
        alice = User(username="alice")
        social = TestUserSocialAuth(
            alice, "ubuntu", "alice", extra_data={"auth_time": 1}, id_key=""
        )

        with assert_auth_error(self, AuthResponseError, "invalid_claim"):
            self.do_start()

        self.assertEqual(social.uid, "alice")
        self.assertEqual(social.id_key, "")

    def test_aborted_generic_begin_does_not_inherit_backend_marker(self) -> None:
        attacker_discovery = self.discovery_body.replace(
            "https://login.ubuntu.com/+openid", "https://attacker.example/openid"
        )
        self.add_openid_response(
            "GET",
            self.openid_url(),
            body=self.discovery_body,
            content_type="application/xrds+xml",
        )
        self.add_openid_response(
            "POST", "https://login.ubuntu.com/+openid", status=400, body="error:no\n"
        )
        self.backend.start()

        # start() discovers twice; the identifier host fails the second fetch,
        # which aborts the generic begin after its endpoint is stored.
        self.add_openid_response(
            "GET",
            "https://attacker.example/",
            body=attacker_discovery,
            content_type="application/xrds+xml",
        )
        self.add_openid_response("GET", "https://attacker.example/", status=503)
        self.add_openid_response(
            "POST", "https://attacker.example/openid", status=400, body="error:no\n"
        )
        strategy = self.strategy.new_request()
        generic = OpenIdAuth(strategy, redirect_uri="/complete/openid/")
        strategy.set_request_data(
            {"openid_identifier": "https://attacker.example/"}, generic
        )
        with assert_auth_error(self, AuthProviderError, "http_error"):
            generic.start()

        session = strategy.session_get("openid")
        assert isinstance(session, dict)
        self.assertEqual(session.get(BACKEND_SESSION_KEY), "openid")
        self.assertEqual(
            session[OpenIdSessionWrapper.endpoint_key]["data"]["server_url"],
            "https://attacker.example/openid",
        )


class TestFixedProviderIdentityNamespace:
    """A fixed provider keeps the stored UID inside its own namespace."""

    def test_ubuntu_accepts_its_own_identity(self) -> None:
        backend = UbuntuOpenId(get_backend({}).strategy)
        identity = "https://login.ubuntu.com/+id/foobar"

        assert (
            backend.get_user_id({}, SimpleNamespace(identity_url=identity)) == identity
        )

    @pytest.mark.parametrize(
        "identity_url",
        [
            "https://example.com/",
            "https://login.ubuntu.com.evil.example/+id/foobar",
            "https://attacker.example/https://login.ubuntu.com/+id/foobar",
        ],
    )
    def test_ubuntu_refuses_delegated_identity(self, identity_url: str) -> None:
        backend = UbuntuOpenId(get_backend({}).strategy)

        with pytest.raises(AuthResponseError) as caught:
            backend.get_user_id({}, SimpleNamespace(identity_url=identity_url))
        assert caught.value.code == "invalid_claim"

    @pytest.mark.parametrize(
        "identity_url",
        [
            "http://login.ubuntu.com/+id/foobar",
            "https://login.ubuntu.com/+id/foobar#fragment",
            "https://login.ubuntu.com/+id/foobar#",
        ],
    )
    def test_ubuntu_refuses_unsafe_identity_url(self, identity_url: str) -> None:
        backend = UbuntuOpenId(get_backend({}).strategy)

        with pytest.raises(AuthResponseError) as caught:
            backend.get_user_id({}, SimpleNamespace(identity_url=identity_url))
        assert caught.value.code == "invalid_claim"

    def test_ubuntu_checks_the_identity_selected_as_id_key(self) -> None:
        backend = UbuntuOpenId(get_backend({}).strategy)

        with pytest.raises(AuthResponseError) as caught:
            backend.get_user_id_for_key(
                {},
                SimpleNamespace(identity_url="https://example.com/"),
                backend.PROTOCOL_ID_KEY,
            )
        assert caught.value.code == "invalid_claim"

    def test_generic_openid_still_accepts_a_delegated_identity(self) -> None:
        backend = OpenIdAuth(get_backend({}).strategy)
        identity = "https://example.com/"

        assert (
            backend.get_user_id({}, SimpleNamespace(identity_url=identity)) == identity
        )
