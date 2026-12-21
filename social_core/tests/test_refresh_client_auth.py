"""Check how clients authenticate when they refresh a token."""

from __future__ import annotations

import unittest
from base64 import b64encode
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import responses

from social_core.backends.bitbucket import BitbucketOAuth2
from social_core.backends.lyft import LyftOAuth2
from social_core.backends.oauth import BaseOAuth2
from social_core.backends.open_id_connect import OpenIdConnectAuth
from social_core.backends.reddit import RedditOAuth2
from social_core.backends.twitter_oauth2 import TwitterOAuth2
from social_core.backends.uber import UberOAuth2
from social_core.backends.yahoo import YahooOAuth2
from social_core.exceptions import AuthResponseError
from social_core.tests.models import TestStorage
from social_core.tests.strategy import TestStrategy
from social_core.utils import parse_qs

if TYPE_CHECKING:
    from requests import PreparedRequest

TOKEN_URL = "https://example.com/token"
BASIC_AUTH = f"Basic {b64encode(b'a-key:a-secret').decode()}"


class BasicAuthOAuth2(BaseOAuth2[Any]):
    name = "basic-auth"
    USE_BASIC_AUTH = True


class RefreshClientAuthTest(unittest.TestCase):
    def setUp(self) -> None:
        self.strategy = TestStrategy(TestStorage)
        self.strategy.set_settings(
            {"SOCIAL_AUTH_KEY": "a-key", "SOCIAL_AUTH_SECRET": "a-secret"}
        )

    def refresh(self, backend: BaseOAuth2[Any], **kwargs) -> PreparedRequest:
        with (
            patch.object(backend, "refresh_token_url", return_value=TOKEN_URL),
            responses.RequestsMock() as mock,
        ):
            mock.add(responses.POST, TOKEN_URL, json={"access_token": "new-token"})
            backend.refresh_token("a-refresh-token", **kwargs)
            return mock.calls[0].request

    def assert_basic_auth(self, request: PreparedRequest) -> None:
        self.assertEqual(request.headers.get("Authorization"), BASIC_AUTH)
        body = parse_qs(request.body)
        self.assertEqual(body["refresh_token"], "a-refresh-token")
        self.assertEqual(body["grant_type"], "refresh_token")
        self.assertNotIn("client_id", body)
        self.assertNotIn("client_secret", body)

    def assert_body_auth(self, request: PreparedRequest) -> None:
        self.assertNotIn("Authorization", request.headers)
        self.assertEqual(
            parse_qs(request.body),
            {
                "refresh_token": "a-refresh-token",
                "grant_type": "refresh_token",
                "client_id": "a-key",
                "client_secret": "a-secret",
            },
        )

    def test_oauth2_sends_credentials_in_body_by_default(self) -> None:
        self.assert_body_auth(self.refresh(BaseOAuth2(self.strategy)))

    def test_oauth2_honors_use_basic_auth(self) -> None:
        self.assert_basic_auth(self.refresh(BasicAuthOAuth2(self.strategy)))

    def test_client_auth_is_resolved_once_per_refresh(self) -> None:
        for backend_class, kwargs in (
            (BaseOAuth2, {}),
            (BasicAuthOAuth2, {}),
            (RedditOAuth2, {"redirect_uri": "https://example.com/complete/"}),
        ):
            backend = backend_class(self.strategy)
            with (
                self.subTest(backend=backend_class.__name__),
                patch.object(
                    backend, "refresh_token_auth", wraps=backend.refresh_token_auth
                ) as refresh_token_auth,
            ):
                self.refresh(backend, **kwargs)
                refresh_token_auth.assert_called_once_with()

    def test_providers_using_basic_auth_for_the_code_exchange(self) -> None:
        for backend_class, kwargs in (
            (BitbucketOAuth2, {}),
            (LyftOAuth2, {}),
            (RedditOAuth2, {"redirect_uri": "https://example.com/complete/"}),
            (TwitterOAuth2, {}),
            (YahooOAuth2, {}),
        ):
            with self.subTest(backend=backend_class.name):
                backend = backend_class(self.strategy)
                self.assert_basic_auth(self.refresh(backend, **kwargs))

    def test_uber_sends_credentials_in_body(self) -> None:
        self.assert_body_auth(self.refresh(UberOAuth2(self.strategy)))

    def test_oidc_follows_advertised_methods(self) -> None:
        backend = OpenIdConnectAuth(self.strategy)
        for config, check in (
            ({}, self.assert_basic_auth),
            (
                {
                    "token_endpoint_auth_methods_supported": [
                        "client_secret_post",
                        "client_secret_basic",
                    ]
                },
                self.assert_basic_auth,
            ),
            (
                {"token_endpoint_auth_methods_supported": ["client_secret_post"]},
                self.assert_body_auth,
            ),
        ):
            with (
                self.subTest(config=config),
                patch.object(backend, "oidc_config", return_value=config),
            ):
                check(self.refresh(backend))

    def test_oidc_configured_method_overrides_advertised_methods(self) -> None:
        for method, advertised, check in (
            ("client_secret_post", "client_secret_basic", self.assert_body_auth),
            ("client_secret_basic", "client_secret_post", self.assert_basic_auth),
        ):
            backend = OpenIdConnectAuth(self.strategy)
            config = {"token_endpoint_auth_methods_supported": [advertised]}
            with (
                self.subTest(method=method),
                patch.object(backend, "TOKEN_ENDPOINT_AUTH_METHOD", method),
                patch.object(backend, "oidc_config", return_value=config),
            ):
                check(self.refresh(backend))

    def test_oidc_discovery_failure_is_reported_for_the_refresh(self) -> None:
        backend = OpenIdConnectAuth(self.strategy)
        error = AuthResponseError(backend, code="malformed_response", stage="begin")
        with (
            patch.object(backend, "oidc_config", side_effect=error),
            patch.object(backend, "refresh_token_url", return_value=TOKEN_URL),
            self.assertRaises(AuthResponseError) as caught,
        ):
            backend.refresh_token("a-refresh-token")
        self.assertEqual(caught.exception.stage, "refresh")
