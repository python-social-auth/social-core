# Keep this shared module cohesive for protocol regression review.
# Redirect regressions share the existing utility fixtures.
# pylint: disable=too-many-lines
import base64
import unittest
from typing import TYPE_CHECKING, cast
from unittest.mock import Mock, patch

import requests

from social_core.backends.base import BaseAuth
from social_core.exceptions import AuthProviderError, AuthResponseError
from social_core.pipeline.utils import partial_prepare
from social_core.tests.exception_helpers import assert_auth_error
from social_core.utils import (
    PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME,
    PARTIAL_TOKEN_PENDING_CONFIRMATION_SESSION_NAME,
    PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME,
    PARTIAL_TOKEN_PENDING_SESSION_NAME,
    PARTIAL_TOKEN_SESSION_NAME,
    build_absolute_uri,
    cache,
    handle_http_errors,
    is_url,
    partial_pipeline_data,
    partial_pipeline_result,
    sanitize_redirect,
    slugify,
    url_add_parameters,
    user_is_active,
    user_is_authenticated,
)

from .models import TestPartial, TestStorage
from .strategy import TestStrategy

if TYPE_CHECKING:
    from social_core.storage import PartialMixin, UserProtocol


class CacheTest(unittest.TestCase):
    def test_bound_and_unbound_method_controls(self) -> None:
        class Owner:
            @cache(ttl=86400)
            def fetch(self, key: str, *, variant: str = "a") -> tuple[str, str]:
                return (key, variant)

        owner = Owner()
        first: tuple[str, str] = owner.fetch("first", variant="b")
        self.assertIs(Owner.fetch(owner, "first", variant="b"), first)

        owner.fetch.invalidate(owner, "first", variant="b")
        second = owner.fetch("first", variant="b")
        self.assertIsNot(second, first)

        refreshed: tuple[str, str] = owner.fetch.refresh(owner, "first", variant="b")
        self.assertIsNot(refreshed, second)
        self.assertIs(Owner.fetch(owner, "first", variant="b"), refreshed)

        refreshed = Owner.fetch.refresh(owner, "first", variant="b")
        self.assertIs(owner.fetch("first", variant="b"), refreshed)
        Owner.fetch.invalidate()
        self.assertIsNot(owner.fetch("first", variant="b"), refreshed)

    def test_falsy_values_are_cached_and_used_as_fallback(self) -> None:
        value: int | bool | list | dict | None
        for value in ({}, [], 0, False, None):
            with self.subTest(value=value):
                fetch = Mock(return_value=value)
                cached = cache(ttl=86400)(fetch)
                owner = object()
                with patch("social_core.utils._time", return_value=1000):
                    self.assertIs(cached(owner, "first"), value)
                    self.assertIs(cached(owner, "first"), value)
                fetch.assert_called_once_with(owner, "first")

                fetch.side_effect = RuntimeError("fetch failed")
                with patch("social_core.utils._time", return_value=1000 + 86401):
                    self.assertIs(cached(owner, "first"), value)
                self.assertEqual(fetch.call_count, 2)

    def test_invalidate_one_entry_preserves_other_arguments_and_classes(self) -> None:
        fetch = Mock(side_effect=lambda *_args, **_kwargs: object())
        cached = cache(ttl=86400)(fetch)
        owner = object()
        other_owner = Mock()
        first = cached(owner, "first", variant="a")
        other_argument = cached(owner, "second", variant="a")
        other_keyword = cached(owner, "first", variant="b")
        other_class = cached(other_owner, "first", variant="a")

        cached.invalidate(owner, "first", variant="a")

        self.assertIsNot(cached(owner, "first", variant="a"), first)
        self.assertIs(cached(owner, "second", variant="a"), other_argument)
        self.assertIs(cached(owner, "first", variant="b"), other_keyword)
        self.assertIs(cached(other_owner, "first", variant="a"), other_class)
        self.assertEqual(fetch.call_count, 5)

    def test_invalidate_all_entries_remains_supported(self) -> None:
        fetch = Mock(side_effect=lambda *_args: object())
        cached = cache(ttl=86400)(fetch)
        owner = object()
        first = cached(owner, "first")
        second = cached(owner, "second")

        cached.invalidate()

        self.assertIsNot(cached(owner, "first"), first)
        self.assertIsNot(cached(owner, "second"), second)
        self.assertEqual(fetch.call_count, 4)

    def test_invalidate_missing_entry_preserves_cached_values(self) -> None:
        fetch = Mock(return_value=object())
        cached = cache(ttl=86400)(fetch)
        owner = object()
        value = cached(owner, "present")

        cached.invalidate(owner, "missing")

        self.assertIs(cached(owner, "present"), value)
        fetch.assert_called_once_with(owner, "present")

    def test_refresh_replaces_only_matching_entry(self) -> None:
        fetch = Mock(side_effect=lambda *_args, **_kwargs: object())
        cached = cache(ttl=86400)(fetch)
        owner = object()
        other_owner = Mock()
        first = cached(owner, "first", variant="a")
        other_argument = cached(owner, "second", variant="a")
        other_keyword = cached(owner, "first", variant="b")
        other_class = cached(other_owner, "first", variant="a")

        refreshed = cached.refresh(owner, "first", variant="a")

        self.assertIsNot(refreshed, first)
        self.assertIs(cached(owner, "first", variant="a"), refreshed)
        self.assertIs(cached(owner, "second", variant="a"), other_argument)
        self.assertIs(cached(owner, "first", variant="b"), other_keyword)
        self.assertIs(cached(other_owner, "first", variant="a"), other_class)
        self.assertEqual(fetch.call_count, 5)

    def test_failed_refresh_preserves_value_and_expiry_time(self) -> None:
        fetch = Mock(return_value=object())
        cached = cache(ttl=86400)(fetch)
        owner = object()
        with patch("social_core.utils._time", return_value=1000):
            value = cached(owner, "first")
        fetch.side_effect = RuntimeError("fetch failed")

        with (
            patch("social_core.utils._time", return_value=2000),
            self.assertRaisesRegex(RuntimeError, "fetch failed"),
        ):
            cached.refresh(owner, "first")

        self.assertEqual(fetch.call_count, 2)
        with patch("social_core.utils._time", return_value=1000 + 86400):
            self.assertIs(cached(owner, "first"), value)
        self.assertEqual(fetch.call_count, 2)
        with patch("social_core.utils._time", return_value=1000 + 86401):
            self.assertIs(cached(owner, "first"), value)
        self.assertEqual(fetch.call_count, 3)

    def test_successful_refresh_renews_expiry_time(self) -> None:
        fetch = Mock(side_effect=lambda *_args: object())
        cached = cache(ttl=86400)(fetch)
        owner = object()
        with patch("social_core.utils._time", return_value=1000):
            first = cached(owner, "first")
        with patch("social_core.utils._time", return_value=2000):
            refreshed = cached.refresh(owner, "first")

        self.assertIsNot(refreshed, first)
        with patch("social_core.utils._time", return_value=1000 + 86401):
            self.assertIs(cached(owner, "first"), refreshed)
        self.assertEqual(fetch.call_count, 2)


class SanitizeRedirectTest(unittest.TestCase):
    def test_none_redirect(self) -> None:
        self.assertEqual(sanitize_redirect(["myapp.com"], None), None)

    def test_empty_redirect(self) -> None:
        self.assertEqual(sanitize_redirect(["myapp.com"], ""), None)

    def test_dict_redirect(self) -> None:
        self.assertEqual(sanitize_redirect(["myapp.com"], {}), None)

    def test_invalid_redirect(self) -> None:
        self.assertEqual(sanitize_redirect(["myapp.com"], {"foo": "bar"}), None)

    def test_wrong_path_redirect(self) -> None:
        self.assertEqual(
            sanitize_redirect(["myapp.com"], "http://notmyapp.com/path/"), None
        )

    def test_invalid_evil_redirect(self) -> None:
        self.assertEqual(sanitize_redirect(["myapp.com"], "///evil.com"), None)

    def test_invalid_backslash_redirect(self) -> None:
        self.assertEqual(sanitize_redirect(["myapp.com"], "/\\evil.com"), None)

    def test_invalid_control_character_redirect(self) -> None:
        self.assertEqual(sanitize_redirect(["myapp.com"], "/path/\n"), None)

    def test_invalid_absolute_url_without_host_redirect(self) -> None:
        for url in [
            "https:///evil.example/path",
            "http:////evil.example/path",
            "http:///evil.example",
            "http:evil.example/path",
            "http:/evil.example/path",
            "https:///myapp.com/path",
        ]:
            self.assertEqual(sanitize_redirect(["myapp.com"], url), None)

    def test_invalid_non_web_scheme_redirect(self) -> None:
        for url in [
            "javascript://myapp.com/%0Aalert(1)",
            "vbscript://myapp.com/msgbox(1)",
            "ftp://myapp.com/path",
            "custom-scheme://myapp.com/path",
        ]:
            self.assertEqual(sanitize_redirect(["myapp.com"], url), None)

    def test_valid_absolute_redirect(self) -> None:
        self.assertEqual(
            sanitize_redirect(["myapp.com"], "http://myapp.com/path/"),
            "http://myapp.com/path/",
        )

    def test_valid_relative_redirect(self) -> None:
        self.assertEqual(sanitize_redirect(["myapp.com"], "/path/"), "/path/")

    def test_multiple_hosts(self) -> None:
        allowed_hosts = ["myapp1.com", "myapp2.com"]
        for host in allowed_hosts:
            url = f"http://{host}/path/"
            self.assertEqual(sanitize_redirect(allowed_hosts, url), url)

    def test_invalid_unicode_nfkc_redirect(self) -> None:
        """URLs with invalid netloc chars under NFKC like \u2100 should return None"""
        self.assertEqual(
            sanitize_redirect(["myapp.com"], "https://evil.c\u2100.myapp.com"), None
        )

    def test_multiple_hosts_wrong_host(self) -> None:
        self.assertEqual(
            sanitize_redirect(
                ["myapp1.com", "myapp2.com"], "http://notmyapp.com/path/"
            ),
            None,
        )


class SanitizeRedirectAllowedSchemesTest(unittest.TestCase):
    schemes = ("http", "https", "com.example.app")

    def test_allowed_private_use_scheme(self) -> None:
        for url in [
            "com.example.app://oauth2redirect",
            "com.example.app:/oauth2redirect",
            "com.example.app://oauth2redirect?code=1234",
        ]:
            self.assertEqual(sanitize_redirect(["myapp.com"], url, self.schemes), url)

    def test_allowed_scheme_ignores_host_allowlist(self) -> None:
        url = "com.example.app://not-a-real-host/path"
        self.assertEqual(sanitize_redirect(["myapp.com"], url, self.schemes), url)

    def test_scheme_not_in_allowlist(self) -> None:
        for url in [
            "com.other.app://oauth2redirect",
            "javascript://myapp.com/%0Aalert(1)",
            "ftp://myapp.com/path",
        ]:
            self.assertEqual(sanitize_redirect(["myapp.com"], url, self.schemes), None)

    def test_web_urls_still_checked_against_hosts(self) -> None:
        self.assertEqual(
            sanitize_redirect(["myapp.com"], "http://myapp.com/path/", self.schemes),
            "http://myapp.com/path/",
        )
        self.assertEqual(
            sanitize_redirect(["myapp.com"], "http://notmyapp.com/path/", self.schemes),
            None,
        )

    def test_relative_redirect_still_allowed(self) -> None:
        self.assertEqual(
            sanitize_redirect(["myapp.com"], "/path/", self.schemes), "/path/"
        )

    def test_evil_urls_still_rejected(self) -> None:
        for url in ["///evil.com", "/\\evil.com", "/path/\n"]:
            self.assertEqual(sanitize_redirect(["myapp.com"], url, self.schemes), None)

    def test_scheme_matching_is_case_insensitive(self) -> None:
        url = "com.example.app://oauth2redirect"
        self.assertEqual(
            sanitize_redirect(["myapp.com"], url, {"Com.Example.App"}), url
        )
        self.assertEqual(
            sanitize_redirect(
                ["myapp.com"], "COM.EXAMPLE.APP://oauth2redirect", {"com.example.app"}
            ),
            "COM.EXAMPLE.APP://oauth2redirect",
        )

    def test_restricting_schemes_blocks_web_urls(self) -> None:
        self.assertEqual(
            sanitize_redirect(
                ["myapp.com"], "http://myapp.com/path/", ("com.example.app",)
            ),
            None,
        )


class IsUrlTest(unittest.TestCase):
    def test_web_urls(self) -> None:
        for value in ["http://myapp.com/", "https://myapp.com/", "/path/"]:
            self.assertEqual(is_url(value), True)

    def test_non_urls(self) -> None:
        for value in [None, "LOGIN_REDIRECT_URL", "com.example.app://oauth2redirect"]:
            self.assertEqual(is_url(value), False)

    def test_allowed_private_use_scheme(self) -> None:
        self.assertEqual(
            is_url("com.example.app://oauth2redirect", {"com.example.app"}), True
        )

    def test_scheme_not_in_allowlist(self) -> None:
        self.assertEqual(
            is_url("com.other.app://oauth2redirect", {"com.example.app"}), False
        )

    def test_setting_names_are_not_urls(self) -> None:
        self.assertEqual(is_url("LOGIN_REDIRECT_URL", {"com.example.app"}), False)

    def test_malformed_web_scheme_not_promoted(self) -> None:
        self.assertEqual(is_url("http:evil.example/path", {"http", "https"}), False)

    def test_malformed_url_does_not_raise(self) -> None:
        for value in ["foo://[bad", "com.example.app://[::1", "foo://["]:
            self.assertEqual(is_url(value, {"foo", "com.example.app"}), False)

    def test_scheme_matching_is_case_insensitive(self) -> None:
        self.assertEqual(
            is_url("com.example.app://oauth2redirect", {"Com.Example.App"}), True
        )
        self.assertEqual(
            is_url("COM.EXAMPLE.APP://oauth2redirect", {"com.example.app"}), True
        )


class UserIsAuthenticatedTest(unittest.TestCase):
    def test_user_is_anonymous(self) -> None:
        class User:
            is_authenticated = False

        self.assertFalse(user_is_authenticated(cast("UserProtocol", User())))

    def test_user_is_anonymous_callable(self) -> None:
        class User:
            def is_authenticated(self) -> bool:
                return False

        self.assertFalse(user_is_authenticated(cast("UserProtocol", User())))

    def test_user_is_none(self) -> None:
        self.assertEqual(user_is_authenticated(None), False)

    def test_user_is_not_none(self) -> None:
        self.assertEqual(user_is_authenticated(cast("UserProtocol", object())), True)

    def test_user_has_is_authenticated(self) -> None:
        class User:
            is_authenticated = True

        self.assertEqual(user_is_authenticated(cast("UserProtocol", User())), True)

    def test_user_has_is_authenticated_callable(self) -> None:
        class User:
            def is_authenticated(self) -> bool:
                return True

        self.assertEqual(user_is_authenticated(cast("UserProtocol", User())), True)


class UserIsActiveTest(unittest.TestCase):
    def test_user_is_none(self) -> None:
        self.assertEqual(user_is_active(None), False)

    def test_user_is_not_none(self) -> None:
        self.assertEqual(user_is_active(cast("UserProtocol", object())), True)

    def test_user_has_is_active(self) -> None:
        class User:
            is_active = True

        self.assertEqual(user_is_active(cast("UserProtocol", User())), True)

    def test_user_has_is_active_callable(self) -> None:
        class User:
            def is_active(self) -> bool:
                return True

        self.assertEqual(user_is_active(cast("UserProtocol", User())), True)


class SlugifyTest(unittest.TestCase):
    def test_slugify_formats(self) -> None:
        self.assertEqual(slugify("FooBar"), "foobar")
        self.assertEqual(slugify("Foo Bar"), "foo-bar")
        self.assertEqual(slugify("Foo (Bar)"), "foo-bar")


class UrlAddParametersTest(unittest.TestCase):
    url = "https://provider.example/authorize?foo=bar"

    def test_quoted_query(self) -> None:
        self.assertEqual(
            url_add_parameters(self.url, {"redirect_uri": "https://myapp.com/a b"}),
            f"{self.url}&redirect_uri=https%3A%2F%2Fmyapp.com%2Fa+b",
        )

    def test_repeated_and_blank_parameters_are_preserved(self) -> None:
        self.assertEqual(
            url_add_parameters(
                "https://provider.example/authorize?tag=a&tag=b&empty=",
                {"page": "2"},
            ),
            "https://provider.example/authorize?tag=a&tag=b&empty=&page=2",
        )

    def test_unquoted_query(self) -> None:
        self.assertEqual(
            url_add_parameters(
                self.url,
                {
                    "redirect_uri": "https://myapp.com/complete/?a=b",
                    "scope": "user:email read+write name%20email a b",
                },
                True,
            ),
            f"{self.url}&redirect_uri=https://myapp.com/complete/?a=b"
            "&scope=user:email+read+write+name%20email+a+b",
        )

    def test_unquoted_query_keeps_delimiters_quoted(self) -> None:
        self.assertEqual(
            url_add_parameters(
                self.url,
                {"client_id": "a&redirect_uri=x;state=y#\r\n\u00e9", "state": "z"},
                True,
            ),
            f"{self.url}&client_id=a%26redirect_uri=x%3Bstate=y%23%0D%0A%C3%A9&state=z",
        )


class BuildAbsoluteURITest(unittest.TestCase):
    host = "http://foobar.com"

    def test_path_none(self) -> None:
        self.assertEqual(build_absolute_uri(self.host), self.host)

    def test_path_empty(self) -> None:
        self.assertEqual(build_absolute_uri(self.host, ""), self.host)

    def test_path_http(self) -> None:
        self.assertEqual(
            build_absolute_uri(self.host, "http://barfoo.com"), "http://barfoo.com"
        )

    def test_path_https(self) -> None:
        self.assertEqual(
            build_absolute_uri(self.host, "https://barfoo.com"), "https://barfoo.com"
        )

    def test_host_ends_with_slash_and_path_starts_with_slash(self) -> None:
        assert self.host, "Subclasses must set the host attribute"
        self.assertEqual(
            build_absolute_uri(f"{self.host}/", "/foo/bar"), "http://foobar.com/foo/bar"
        )

    def test_absolute_uri(self) -> None:
        self.assertEqual(
            build_absolute_uri(self.host, "/foo/bar"), "http://foobar.com/foo/bar"
        )


class PartialPrepareTest(unittest.TestCase):
    def test_django_multivalue_dict_keeps_flat_values(self) -> None:
        class MultiValueDict(dict):
            def dict(self):
                return {key: values[-1] for key, values in self.items()}

        class QueryDict(MultiValueDict):
            pass

        strategy = TestStrategy(TestStorage)
        backend = Mock()
        backend.name = "test-backend"
        response = QueryDict(
            {
                "id": ["123456789"],
                "username": ["demo_user"],
                "first_name": ["Alice"],
            }
        )

        partial = partial_prepare(strategy, backend, 0, response=response)

        self.assertEqual(
            partial.kwargs["response"],
            {
                "id": "123456789",
                "username": "demo_user",
                "first_name": "Alice",
            },
        )


class CleanPartialPipelineTest(unittest.TestCase):
    def test_clean_partial_pipeline_clears_pending_external_resume(self) -> None:
        strategy = TestStrategy(TestStorage)
        partial = TestPartial.prepare("test-backend", 0, {"args": [], "kwargs": {}})
        partial.token = "external-token"
        partial.save()
        strategy.session_set(PARTIAL_TOKEN_PENDING_SESSION_NAME, partial.token)
        strategy.session_set(PARTIAL_TOKEN_PENDING_CONFIRMATION_SESSION_NAME, "nonce")
        strategy.session_set(
            PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME, {"verification_code": "123456"}
        )

        strategy.clean_partial_pipeline(partial.token)

        self.assertIsNone(TestPartial.load(partial.token))
        self.assertIsNone(strategy.session_get(PARTIAL_TOKEN_PENDING_SESSION_NAME))
        self.assertIsNone(
            strategy.session_get(PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME)
        )
        self.assertIsNone(
            strategy.session_get(PARTIAL_TOKEN_PENDING_CONFIRMATION_SESSION_NAME)
        )


class PartialPipelineData(unittest.TestCase):
    def test_returns_partial_when_uid_and_email_do_match(self) -> None:
        email = "foo@example.com"
        backend = self._backend({"uid": email})
        backend.strategy.get_request_data.return_value = {backend.ID_KEY: email}
        key, val = ("foo", "bar")
        partial = cast(
            "PartialMixin", partial_pipeline_data(backend, None, *(), **{key: val})
        )
        self.assertIsNotNone(partial)
        self.assertIn(key, partial.kwargs)
        self.assertEqual(partial.kwargs[key], val)
        self.assertEqual(backend.strategy.clean_partial_pipeline.call_count, 0)

    def test_returns_partial_when_request_token_matches_session_id(self) -> None:
        backend = self._backend(request_data={"partial_token": "session-token"})
        partial = partial_pipeline_data(backend)
        self.assertIsNotNone(partial)
        backend.strategy.partial_load.assert_called_once_with("session-token")

    def test_same_session_external_resume_requires_confirmation(self) -> None:
        response = object()
        backend = self._backend(
            request_data={
                "partial_token": "session-token",
                "verification_code": "123456",
            },
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )
        backend.strategy.partial_pipeline_external_resume_confirmation.return_value = (
            response
        )

        result = partial_pipeline_result(backend)

        self.assertIsNone(result.partial)
        self.assertEqual(result.response, response)
        self.assertFalse(result.halt)
        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_SESSION_NAME, "session-token"
        )
        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME,
            {"partial_token": "session-token", "verification_code": "123456"},
        )

    def test_same_session_external_resume_rejects_initial_confirmation(self) -> None:
        response = object()
        backend = self._backend(
            request_data={
                "partial_token": "session-token",
                "partial_pipeline_confirm": "1",
                "verification_code": "123456",
            },
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )
        backend.strategy.partial_pipeline_external_resume_confirmation.return_value = (
            response
        )

        result = partial_pipeline_result(backend)

        self.assertIsNone(result.partial)
        self.assertEqual(result.response, response)
        backend.strategy.partial_pipeline_external_resume_confirmed.assert_not_called()
        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_SESSION_NAME, "session-token"
        )
        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME,
            {
                "partial_token": "session-token",
                "partial_pipeline_confirm": "1",
                "verification_code": "123456",
            },
        )

    def test_same_session_external_resume_without_request_data_resumes(self) -> None:
        backend = self._backend(
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )

        result = partial_pipeline_result(backend)

        self.assertIsNotNone(result.partial)
        backend.strategy.partial_pipeline_external_resume_confirmation.assert_not_called()

    def test_same_session_external_resume_without_request_token_requires_confirmation(
        self,
    ) -> None:
        response = object()
        backend = self._backend(
            request_data={"verification_code": "123456"},
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )
        backend.strategy.partial_pipeline_external_resume_confirmation.return_value = (
            response
        )

        result = partial_pipeline_result(backend)

        self.assertIsNone(result.partial)
        self.assertEqual(result.response, response)
        self.assertFalse(result.halt)
        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_SESSION_NAME, "session-token"
        )
        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME,
            {"verification_code": "123456"},
        )

    def test_request_token_without_session_match_is_halted(self) -> None:
        backend = self._backend(
            request_data={"partial_token": "attacker-token"},
            session_id="session-token",
            partial_id="attacker-token",
        )
        result = partial_pipeline_result(backend)
        self.assertIsNone(result.partial)
        self.assertIsNone(result.response)
        self.assertTrue(result.halt)
        self.assertEqual(backend.strategy.clean_partial_pipeline.call_count, 0)

    def test_external_resume_stores_pending_token_and_returns_confirmation(
        self,
    ) -> None:
        response = object()
        backend = self._backend(
            request_data={
                "partial_token": "external-token",
                "verification_code": "123456",
            },
            session_id=None,
            partial_id="external-token",
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )
        backend.strategy.partial_pipeline_external_resume_confirmation.return_value = (
            response
        )

        result = partial_pipeline_result(backend)

        self.assertIsNone(result.partial)
        self.assertEqual(result.response, response)
        self.assertFalse(result.halt)
        backend.strategy.partial_pipeline_external_resume_confirmation.assert_called_once()
        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_SESSION_NAME, "external-token"
        )
        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME,
            {"partial_token": "external-token", "verification_code": "123456"},
        )

    def test_external_resume_stores_plain_pending_request_data(self) -> None:
        class MultiValueDict(dict):
            def get(self, key, default=None):
                value = super().get(key, default)
                if isinstance(value, list):
                    return value[-1]
                return value

            def dict(self):
                return {key: values[-1] for key, values in self.items()}

        class QueryDict(MultiValueDict):
            pass

        response = object()
        backend = self._backend(
            request_data=QueryDict(
                {
                    "partial_token": ["external-token"],
                    "verification_code": ["123456"],
                }
            ),
            session_id=None,
            partial_id="external-token",
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )
        backend.strategy.partial_pipeline_external_resume_confirmation.return_value = (
            response
        )

        partial_pipeline_result(backend)

        backend.strategy.session_set.assert_any_call(
            PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME,
            {"partial_token": "external-token", "verification_code": "123456"},
        )

    def test_external_resume_without_confirmation_handler_halts(self) -> None:
        backend = self._backend(
            request_data={"partial_token": "external-token"},
            session_id=None,
            partial_id="external-token",
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )

        result = partial_pipeline_result(backend)

        self.assertIsNone(result.partial)
        self.assertIsNone(result.response)
        self.assertTrue(result.halt)
        self.assertEqual(backend.strategy.session_set.call_count, 0)

    def test_unconfirmed_external_resume_halts(self) -> None:
        backend = self._backend(
            request_data={"partial_pipeline_confirm": "1"},
            session_id=None,
            pending_resume={
                "token": "external-token",
                "request": {
                    "partial_token": "external-token",
                    "verification_code": "123456",
                },
            },
            partial_id="external-token",
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )
        backend.strategy.partial_pipeline_external_resume_confirmed.return_value = False

        result = partial_pipeline_result(backend)

        self.assertIsNone(result.partial)
        self.assertIsNone(result.response)
        self.assertTrue(result.halt)

    def test_confirmed_external_resume_uses_pending_request_data(self) -> None:
        backend = self._backend(
            request_data={"partial_pipeline_confirm": "1"},
            session_id=None,
            pending_resume={
                "token": "external-token",
                "request": {
                    "partial_token": "external-token",
                    "verification_code": "123456",
                },
            },
            partial_id="external-token",
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )

        result = partial_pipeline_result(backend, request=object())

        self.assertIsNotNone(result.partial)
        assert result.partial is not None
        assert result.partial.request_data is not None
        self.assertEqual(result.partial.request_data["partial_token"], "external-token")
        self.assertEqual(result.partial.request_data["verification_code"], "123456")
        self.assertEqual(result.partial.request_data["partial_pipeline_confirm"], "1")

    def test_confirmed_same_session_resume_uses_pending_request_data(self) -> None:
        backend = self._backend(
            request_data={
                "partial_token": "session-token",
                "partial_pipeline_confirm": "1",
            },
            pending_resume={
                "token": "session-token",
                "request": {
                    "partial_token": "session-token",
                    "verification_code": "123456",
                },
            },
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )

        result = partial_pipeline_result(backend, request=object())

        self.assertIsNotNone(result.partial)
        assert result.partial is not None
        assert result.partial.request_data is not None
        self.assertEqual(result.partial.request_data["partial_token"], "session-token")
        self.assertEqual(result.partial.request_data["verification_code"], "123456")

    def test_confirmation_data_keeps_current_field_precedence(self) -> None:
        backend = self._backend(
            request_data={
                "partial_pipeline_confirm": "1",
                "verification_code": "current",
            },
            session_id=None,
            pending_resume={
                "token": "external-token",
                "request": {
                    "partial_token": "external-token",
                    "verification_code": "saved",
                },
            },
            partial_id="external-token",
            partial_data={PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME: True},
        )
        result = partial_pipeline_result(backend)
        self.assertIsNotNone(result.partial)
        assert result.partial is not None
        assert result.partial.request_data is not None
        self.assertEqual(result.partial.request_data["verification_code"], "current")
        self.assertNotIn("request", result.partial.kwargs)

    def test_clean_pipeline_when_uid_does_not_match(self) -> None:
        backend = self._backend({"uid": "foo@example.com"})
        backend.strategy.get_request_data.return_value = {
            backend.ID_KEY: "bar@example.com"
        }
        key, val = ("foo", "bar")
        partial = partial_pipeline_data(backend, None, *(), **{key: val})
        self.assertIsNone(partial)
        self.assertEqual(backend.strategy.clean_partial_pipeline.call_count, 1)

    def test_clean_pipeline_when_new_response_carries_matching_uid(self) -> None:
        email = "foo@example.com"
        backend = self._backend({"uid": email})
        backend.answers_pending_request.return_value = True
        backend.strategy.get_request_data.return_value = {backend.ID_KEY: email}
        self.assertIsNone(partial_pipeline_data(backend))
        self.assertEqual(backend.strategy.clean_partial_pipeline.call_count, 1)

    def test_kwargs_included_in_result(self) -> None:
        backend = self._backend()
        key, val = ("foo", "bar")
        partial = cast(
            "PartialMixin", partial_pipeline_data(backend, None, *(), **{key: val})
        )
        self.assertIsNotNone(partial)
        self.assertIn(key, partial.kwargs)
        self.assertEqual(partial.kwargs[key], val)
        self.assertEqual(backend.strategy.clean_partial_pipeline.call_count, 0)

    def test_configurable_id_key(self) -> None:
        """Test that ID_KEY can be configured via settings"""
        email = "foo@example.com"
        backend = self._backend({"uid": email})
        # Configure a different ID_KEY via id_key() method
        backend.id_key.return_value = "custom_id"
        backend.strategy.get_request_data.return_value = {"custom_id": email}
        key, val = ("foo", "bar")
        partial = cast(
            "PartialMixin", partial_pipeline_data(backend, None, *(), **{key: val})
        )
        self.assertIsNotNone(partial)
        self.assertIn(key, partial.kwargs)
        self.assertEqual(partial.kwargs[key], val)
        self.assertEqual(backend.strategy.clean_partial_pipeline.call_count, 0)

    def _backend(
        self,
        session_kwargs=None,
        request_data=None,
        session_id: str | None = "session-token",
        pending_resume=None,
        partial_id="session-token",
        partial_data=None,
        settings=None,
    ):
        backend = Mock()
        backend.ID_KEY = "email"
        backend.ASSOCIATION_ONLY = False
        backend.answers_pending_request.return_value = False
        backend.name = "mock-backend"
        backend.id_key.return_value = "email"
        settings = settings or {}

        def setting(name, default=None):
            return settings.get(name, default)

        strategy = Mock()
        strategy.request = None
        strategy.get_request_data.return_value = request_data or {}
        strategy.to_session_value.side_effect = lambda value: value
        strategy.from_session_value.side_effect = lambda value: value
        session_values = {
            PARTIAL_TOKEN_SESSION_NAME: session_id,
            PARTIAL_TOKEN_PENDING_SESSION_NAME: (pending_resume or {}).get("token"),
            PARTIAL_TOKEN_PENDING_REQUEST_SESSION_NAME: (pending_resume or {}).get(
                "request"
            ),
        }
        strategy.session_get.side_effect = lambda name, default=None: (
            session_values.get(name, default)
        )
        partial = TestPartial.prepare(
            backend.name, 0, {"args": [], "kwargs": session_kwargs or {}}
        )
        partial.token = partial_id
        if partial_data:
            partial.data.update(partial_data)
        strategy.partial_load.return_value = partial
        strategy.redirect.return_value = Mock()
        strategy.partial_pipeline_external_resume_confirmation.return_value = None
        strategy.partial_pipeline_external_resume_confirmed.return_value = True

        backend.strategy = strategy
        backend.setting.side_effect = setting
        return backend


class GetKeyAndSecretBasicAuthTest(unittest.TestCase):
    def test_basic_auth_returns_bytes(self) -> None:
        """Test that method returns bytes with base64 encoding"""
        test_setting = {"KEY": "test_key", "SECRET": "test_secret"}
        backend: BaseAuth[object] = BaseAuth(strategy=Mock())
        with patch("social_core.backends.base.BaseAuth.setting", new=test_setting.get):
            result = backend.get_key_and_secret_basic_auth()
            expected = b"Basic " + base64.b64encode(b"test_key:test_secret")
            self.assertEqual(result, expected)
            self.assertIsInstance(result, bytes)


class HandleHttpErrorsTest(unittest.TestCase):
    def test_unauthorized_and_forbidden_raise_auth_forbidden(self) -> None:
        backend: BaseAuth[object] = BaseAuth(TestStrategy(TestStorage))

        @handle_http_errors
        def fail(_backend, error):
            raise error

        for status_code in (401, 403):
            with self.subTest(status_code=status_code):
                response = Mock(
                    spec=requests.Response, status_code=status_code, headers={}
                )
                response.json.side_effect = ValueError
                error = requests.HTTPError(response=response)

                with self.assertRaises(AuthProviderError) as context:
                    fail(backend, error)

                self.assertIs(context.exception.__cause__, error)


class IdKeyConfigurabilityTest(unittest.TestCase):
    """Test that ID_KEY is configurable via settings"""

    def test_id_key_uses_class_attribute_by_default(self) -> None:
        """Test that id_key() returns class attribute when no setting is provided"""
        strategy = Mock()
        strategy.setting = Mock(return_value=None)
        backend: BaseAuth[object] = BaseAuth(strategy=strategy)
        backend.ID_KEY = "default_id"

        result = backend.id_key()

        self.assertEqual(result, "default_id")
        strategy.setting.assert_called_once_with(
            "ID_KEY", default=None, backend=backend
        )

    def test_id_key_uses_setting_when_provided(self) -> None:
        """Test that id_key() returns setting value when provided"""
        strategy = Mock()
        strategy.setting = Mock(return_value="custom_id")
        backend: BaseAuth[object] = BaseAuth(strategy=strategy)
        backend.ID_KEY = "default_id"

        result = backend.id_key()

        self.assertEqual(result, "custom_id")
        strategy.setting.assert_called_once_with(
            "ID_KEY", default=None, backend=backend
        )

    def test_get_user_id_uses_configurable_id_key(self) -> None:
        """Test that get_user_id() uses the configurable id_key()"""
        strategy = Mock()
        strategy.setting = Mock(return_value="custom_user_id")
        backend: BaseAuth[object] = BaseAuth(strategy=strategy)
        backend.ID_KEY = "default_id"

        response = {"custom_user_id": "12345", "default_id": "67890"}
        result = backend.get_user_id({}, response)

        self.assertEqual(result, "12345")
        strategy.setting.assert_called_with("ID_KEY", default=None, backend=backend)

    def test_get_user_id_rejects_missing_id_key(self) -> None:
        for configured_id_key, requires_user_id in (
            ("missing_id", False),
            (None, True),
        ):
            strategy = Mock()
            strategy.setting = Mock(return_value=configured_id_key)
            backend: BaseAuth[object] = BaseAuth(strategy=strategy)
            backend.ID_KEY = "missing_id"
            backend.REQUIRES_USER_ID = requires_user_id

            for response in ({}, {"missing_id": None}, {"missing_id": ""}):
                with (
                    self.subTest(
                        configured_id_key=configured_id_key,
                        requires_user_id=requires_user_id,
                        response=response,
                    ),
                    assert_auth_error(self, AuthResponseError, "missing_claim"),
                ):
                    backend.get_user_id({}, response)
