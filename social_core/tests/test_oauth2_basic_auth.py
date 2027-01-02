"""OAuth2 token endpoint client authentication (RFC 6749 §2.3.1)."""

from __future__ import annotations

import unittest
from base64 import b64encode
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import responses

from social_core.backends.bitbucket import BitbucketOAuth2
from social_core.backends.chatwork import ChatworkOAuth2
from social_core.backends.fitbit import FitbitOAuth2
from social_core.backends.justgiving import JustGivingOAuth2
from social_core.backends.lyft import LyftOAuth2
from social_core.backends.oauth import BaseOAuth2
from social_core.backends.open_id_connect import OpenIdConnectAuth
from social_core.backends.paypal import PayPalOAuth2
from social_core.backends.reddit import RedditOAuth2
from social_core.backends.spotify import SpotifyOAuth2
from social_core.backends.twitter_oauth2 import TwitterOAuth2
from social_core.backends.uber import UberOAuth2
from social_core.backends.yahoo import YahooOAuth2
from social_core.backends.zoom import ZoomOAuth2
from social_core.tests.models import TestStorage
from social_core.tests.strategy import TestStrategy
from social_core.utils import parse_qs

if TYPE_CHECKING:
    from requests import PreparedRequest

KEY = "client:id +%"
SECRET = "a+b&c=/é%20"
ENCODED = b"client%3Aid+%2B%25:a%2Bb%26c%3D%2F%C3%A9%2520"
TOKEN_URL = "https://example.com/token"


class OAuth2BasicAuthTest(unittest.TestCase):
    def setUp(self) -> None:
        self.strategy = TestStrategy(TestStorage)
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_KEY": KEY,
                "SOCIAL_AUTH_USE_PKCE": False,
                "SOCIAL_AUTH_SECRET": SECRET,
                "SOCIAL_AUTH_TOKEN_ENDPOINT_AUTH_METHOD": "client_secret_basic",
            }
        )

    def exchange(self, backend: BaseOAuth2[Any]) -> PreparedRequest:
        backend.data = {"code": "test-code"}
        with (
            patch.object(backend, "ACCESS_TOKEN_URL", TOKEN_URL),
            patch.object(backend, "access_token_url", return_value=TOKEN_URL),
            patch.object(backend, "validate_state", return_value=None),
            patch.object(backend, "do_auth"),
            patch.object(OpenIdConnectAuth, "validate_and_return_id_token"),
            responses.RequestsMock() as mock,
        ):
            mock.add(
                responses.POST,
                TOKEN_URL,
                json={"access_token": "token", "id_token": "id"},
            )
            backend.auth_complete()
            return mock.calls[0].request

    def assert_basic(self, request: PreparedRequest, credentials: bytes) -> None:
        header = request.headers["Authorization"]
        if isinstance(header, bytes):
            header = header.decode("ascii")
        self.assertEqual(header, "Basic " + b64encode(credentials).decode("ascii"))

    def test_code_exchange(self) -> None:
        for backend_class in (
            BitbucketOAuth2,
            ChatworkOAuth2,
            FitbitOAuth2,
            JustGivingOAuth2,
            LyftOAuth2,
            OpenIdConnectAuth,
            PayPalOAuth2,
            RedditOAuth2,
            SpotifyOAuth2,
            TwitterOAuth2,
            UberOAuth2,
            YahooOAuth2,
            ZoomOAuth2,
        ):
            with self.subTest(backend=backend_class.name):
                backend = backend_class(self.strategy)
                self.assert_basic(self.exchange(backend), ENCODED)

    def test_empty_secret_and_unreserved_characters(self) -> None:
        backend = BitbucketOAuth2(self.strategy)
        with patch.object(backend, "get_key_and_secret", return_value=("a-b_1.~", "")):
            self.assert_basic(self.exchange(backend), b"a-b_1.~:")

    def test_body_credentials(self) -> None:
        request = self.exchange(BaseOAuth2(self.strategy))
        self.assertNotIn("Authorization", request.headers)
        body = parse_qs(request.body)
        self.assertEqual(body["client_id"], KEY)
        self.assertEqual(body["client_secret"], SECRET)

    def test_yahoo_refresh(self) -> None:
        backend = YahooOAuth2(self.strategy)
        with responses.RequestsMock() as mock:
            mock.add(
                responses.POST, backend.ACCESS_TOKEN_URL, json={"access_token": "token"}
            )
            backend.refresh_token("refresh-token")
            self.assert_basic(mock.calls[0].request, ENCODED)
