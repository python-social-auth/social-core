from __future__ import annotations

import base64
import hashlib
import json
from typing import cast

import responses

from social_core.backends.fouro2 import FourO2OAuth2
from social_core.exceptions import AuthResponseError
from social_core.tests.models import User
from social_core.utils import get_querystring

from .oauth import BaseAuthUrlTestMixin, OAuth2Test


class FourO2OAuth2Test(
    OAuth2Test[FourO2OAuth2],
    BaseAuthUrlTestMixin[FourO2OAuth2],
):
    backend_path = "social_core.backends.fouro2.FourO2OAuth2"
    complete_url = "/complete/4o2/"
    code = "a" * 43
    raw_complete_url = "/complete/{0}/?code=" + code
    subject = "pairwise-subject"
    access_token_body = json.dumps(
        {
            "access_token": "grant-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "grant_id": "grant-id",
            "sub": subject,
            "scope": "openid",
        }
    )

    def test_login_with_pkce_and_json_token_exchange(self) -> None:
        user = self.do_start()
        assert isinstance(user, User)
        social = user.social[0]
        self.assertEqual(social.uid, self.subject)
        self.assertEqual(social.id_key, "sub")
        self.assertEqual(social.extra_data["access_token"], "grant-token")
        self.assertTrue(user.username)
        self.assertEqual(user.email, "")

        auth, callback, token = (call.request for call in responses.calls)
        self.assertEqual(auth.method, "GET")
        self.assertEqual(
            cast("str", auth.url).split("?", 1)[0],
            "https://4o2.org/auth",
        )
        query = get_querystring(cast("str", auth.url))
        redirect_uri = self.strategy.build_absolute_uri("/complete/4o2/")
        self.assertTrue(query["state"])
        callback_query = get_querystring(cast("str", callback.url))
        self.assertEqual(callback_query["state"], query["state"])
        self.assertEqual(token.method, "POST")
        self.assertEqual(token.url, "https://4o2.org/v1/oauth/token")
        self.assertEqual(token.headers["Content-Type"], "application/json")
        self.assertEqual(token.headers["Accept"], "application/json")
        self.assertNotIn("Authorization", token.headers)

        assert token.body is not None
        body = json.loads(token.body)
        verifier = body["code_verifier"]
        self.assertRegex(verifier, r"^[A-Za-z0-9._~-]{43,128}$")
        digest = hashlib.sha256(verifier.encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
        self.assertEqual(
            query,
            {
                "client_id": "a-key",
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": "openid",
                "state": query["state"],
                "code_challenge_method": "S256",
                "code_challenge": challenge,
            },
        )
        self.assertEqual(
            body,
            {
                "app_id": "a-key",
                "grant_type": "authorization_code",
                "code": self.code,
                "code_verifier": verifier,
                "redirect_uri": redirect_uri,
            },
        )

    def test_missing_subject_rejects_login(self) -> None:
        self.access_token_body = json.dumps({"access_token": "grant-token"})

        with self.assertRaises(AuthResponseError) as caught:
            self.do_start()

        self.assertEqual(caught.exception.claim, "sub")
        self.assertEqual(caught.exception.code, "missing_claim")
        self.assertFalse(User.cache)

    def test_profile_fields_are_empty(self) -> None:
        self.assertEqual(
            self.backend.get_user_details(
                {
                    "sub": self.subject,
                    "email": "example@example.com",
                    "username": "example",
                }
            ),
            {"email": "", "username": ""},
        )
