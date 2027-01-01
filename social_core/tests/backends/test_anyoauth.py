import json
from typing import cast

import responses

from social_core.exceptions import (
    AuthConfigurationError,
    AuthCredentialError,
    AuthResponseError,
)
from social_core.tests.exception_helpers import assert_auth_error
from social_core.tests.models import User
from social_core.utils import get_querystring, parse_qs

from .oauth import BaseAuthUrlTestMixin, OAuth2PkceS256Test


class AnyOAuthTest(OAuth2PkceS256Test, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.anyoauth.AnyOAuth"
    user_data_url = "https://api.anyoauth.com/v1/profile"
    expected_username = "anyoauth_user"
    access_token_body = json.dumps(
        {
            "access_token": "anyoauth-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid email profile",
        }
    )
    user_data_body = json.dumps(
        {
            "subject": "usr_12345",
            "provider": "google",
            "username": "anyoauth_user",
            "name": "Ada Lovelace",
            "email": "ada@example.com",
            "emailVerified": True,
            "avatarUrl": "https://cdn.example.com/avatar.png",
        }
    )

    def _auth_request(self):
        return next(
            r.request
            for r in responses.calls
            if cast("str", r.request.url).startswith(self.backend.authorization_url())
        )

    def _token_request(self):
        return next(
            r.request
            for r in responses.calls
            if cast("str", r.request.url).startswith(self.backend.access_token_url())
        )

    def _profile_request(self):
        return next(
            r.request
            for r in responses.calls
            if cast("str", r.request.url).startswith(self.backend.profile_url())
        )

    def test_login(self) -> None:
        user = self.do_login()

        self.assertEqual(len(user.social), 1)
        social = user.social[0]
        self.assertEqual(social.uid, "usr_12345")
        self.assertEqual(social.extra_data["subject"], "usr_12345")
        self.assertEqual(social.extra_data["provider"], "google")
        self.assertEqual(social.extra_data["username"], "anyoauth_user")
        self.assertEqual(social.extra_data["name"], "Ada Lovelace")
        self.assertEqual(social.extra_data["email"], "ada@example.com")
        self.assertEqual(social.extra_data["emailVerified"], True)
        self.assertEqual(
            social.extra_data["avatarUrl"], "https://cdn.example.com/avatar.png"
        )
        self.assertEqual(social.extra_data["expires_in"], 3600)
        self.assertEqual(social.extra_data["scope"], "openid email profile")
        self.assertEqual(social.extra_data["access_token"], "anyoauth-access-token")
        self.assertEqual(social.extra_data["token_type"], "Bearer")

        auth_url = cast("str", self._auth_request().url)
        query = get_querystring(auth_url)
        self.assertEqual(query["response_type"], "code")
        self.assertEqual(query["client_id"], "a-key")
        self.assertEqual(query["provider"], "google")
        self.assertEqual(query["code_challenge_method"], "S256")
        self.assertTrue(query["code_challenge"])
        self.assertTrue(query["state"])
        self.assertNotIn("redirect_state", query["redirect_uri"])

        token_body = parse_qs(self._token_request().body)
        self.assertEqual(token_body["grant_type"], "authorization_code")
        self.assertEqual(token_body["client_id"], "a-key")
        self.assertEqual(token_body["client_secret"], "a-secret-key")
        self.assertEqual(token_body["code"], "foobar")
        self.assertEqual(token_body["redirect_uri"], query["redirect_uri"])
        self.assertTrue(token_body["code_verifier"])

        profile_request = self._profile_request()
        self.assertEqual(
            profile_request.headers["Authorization"], "Bearer anyoauth-access-token"
        )
        self.assertEqual(profile_request.headers["Accept"], "application/json")
        self.assertEqual(profile_request.url, "https://api.anyoauth.com/v1/profile")

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()

    def test_provider_parameter_accepts_allowed_values(self) -> None:
        cases = (("github", "github"), ("email", "email"), (" GitHub ", "github"))
        for provider, expected in cases:
            with self.subTest(provider=provider):
                self.strategy.set_settings({"SOCIAL_AUTH_ANYOAUTH_PROVIDER": provider})
                query = get_querystring(self.backend.auth_url())
                self.assertEqual(query["provider"], expected)

    def test_login_with_github_provider(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_ANYOAUTH_PROVIDER": "github"})

        self.do_login()

        query = get_querystring(cast("str", self._auth_request().url))
        self.assertEqual(query["provider"], "github")

    def test_custom_base_url(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_ANYOAUTH_BASE_URL": "https://auth.example.test/"}
        )
        self.user_data_url = "https://auth.example.test/v1/profile"

        self.do_login()

        self.assertEqual(
            self.backend.authorization_url(), "https://auth.example.test/authorize"
        )
        self.assertEqual(
            self.backend.access_token_url(), "https://auth.example.test/v1/token"
        )
        self.assertEqual(
            self.backend.profile_url(), "https://auth.example.test/v1/profile"
        )
        self.assertTrue(
            cast("str", self._auth_request().url).startswith(
                "https://auth.example.test/authorize?"
            )
        )
        self.assertTrue(
            cast("str", self._token_request().url)
            == "https://auth.example.test/v1/token"
        )
        self.assertTrue(
            cast("str", self._profile_request().url)
            == "https://auth.example.test/v1/profile"
        )

    def test_local_http_base_url_allowed(self) -> None:
        for base_url in (
            "http://localhost:8787",
            "http://127.0.0.1:8787/",
            "http://[::1]:8787",
        ):
            with self.subTest(base_url=base_url):
                self.strategy.set_settings({"SOCIAL_AUTH_ANYOAUTH_BASE_URL": base_url})
                self.assertEqual(
                    self.backend.authorization_url(),
                    f"{base_url.rstrip('/')}/authorize",
                )

    def test_invalid_provider_setting_rejected(self) -> None:
        for provider in ("facebook", "", "   ", None, 123):
            with (
                self.subTest(provider=provider),
                self.assertRaises(AuthConfigurationError) as caught,
            ):
                self.strategy.set_settings({"SOCIAL_AUTH_ANYOAUTH_PROVIDER": provider})
                self.backend.auth_url()
            self.assertEqual(caught.exception.code, "invalid_setting")
            self.assertEqual(caught.exception.parameter, "PROVIDER")
            self.assertEqual(caught.exception.stage, "begin")

    def test_invalid_base_url_setting_rejected(self) -> None:
        cases = (
            ("", "missing_setting"),
            ("   ", "missing_setting"),
            ("api.anyoauth.com", "invalid_setting"),
            ("http://api.anyoauth.com", "invalid_setting"),
            ("ftp://api.anyoauth.com", "invalid_setting"),
            ("https://api.anyoauth.com?tenant=1", "invalid_setting"),
            ("https://api.anyoauth.com#fragment", "invalid_setting"),
        )
        for base_url, expected_code in cases:
            with self.subTest(base_url=base_url):
                self.strategy.set_settings({"SOCIAL_AUTH_ANYOAUTH_BASE_URL": base_url})
                for operation in (
                    self.backend.authorization_url,
                    self.backend.access_token_url,
                    self.backend.profile_url,
                ):
                    with self.assertRaises(AuthConfigurationError) as caught:
                        operation()
                    self.assertEqual(caught.exception.code, expected_code)
                    self.assertEqual(caught.exception.parameter, "BASE_URL")
                    self.assertEqual(caught.exception.stage, "begin")

    def test_pkce_is_required(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_ANYOAUTH_USE_PKCE": False})
        with self.assertRaises(AuthConfigurationError) as caught:
            self.backend.auth_url()
        self.assertEqual(caught.exception.code, "invalid_setting")
        self.assertEqual(caught.exception.parameter, "USE_PKCE")

        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_ANYOAUTH_USE_PKCE": True,
                "SOCIAL_AUTH_ANYOAUTH_PKCE_CODE_CHALLENGE_METHOD": "plain",
            }
        )
        with self.assertRaises(AuthConfigurationError) as caught:
            self.backend.auth_url()
        self.assertEqual(caught.exception.code, "invalid_setting")
        self.assertEqual(caught.exception.parameter, "PKCE_CODE_CHALLENGE_METHOD")

    def test_missing_subject_rejected(self) -> None:
        profile = json.loads(cast("str", self.user_data_body))
        for subject in (None, "", "   ", 123, ["usr_12345"]):
            with self.subTest(subject=subject):
                body = dict(profile)
                if subject is None:
                    body.pop("subject")
                else:
                    body["subject"] = subject
                self.user_data_body = json.dumps(body)
                with assert_auth_error(
                    self, AuthResponseError, "missing_claim"
                ) as caught:
                    self.do_login()
                self.assertEqual(caught.exception.claim, "subject")
                self.assertEqual(caught.exception.stage, "user_info")
                self.assertFalse(User.cache)
                responses.reset()

    def test_non_object_profile_rejected(self) -> None:
        self.user_data_body = json.dumps(["usr_12345"])

        with assert_auth_error(self, AuthResponseError, "malformed_response") as caught:
            self.do_login()

        self.assertEqual(caught.exception.stage, "user_info")
        self.assertFalse(User.cache)

    def test_malformed_profile_json_rejected(self) -> None:
        self.user_data_body = "{not-json"

        with assert_auth_error(self, AuthResponseError, "malformed_response") as caught:
            self.do_login()

        self.assertEqual(caught.exception.stage, "user_info")
        self.assertFalse(User.cache)

    def test_token_error_response_rejected(self) -> None:
        self.access_token_body = json.dumps(
            {
                "error": "invalid_grant",
                "error_description": "authorization code expired",
            }
        )

        with assert_auth_error(
            self, AuthCredentialError, "authorization_code_rejected"
        ) as caught:
            self.do_login()

        self.assertEqual(caught.exception.stage, "token_exchange")
        self.assertEqual(caught.exception.provider_code, "invalid_grant")
        self.assertNotIn("a-secret-key", str(caught.exception))
        self.assertNotIn("a-secret-key", caught.exception.detail)
        self.assertFalse(User.cache)

    def test_profile_http_error_does_not_expose_token(self) -> None:
        responses.add(
            responses.GET,
            self.user_data_url,
            status=401,
            body=json.dumps({"error": "invalid_token"}),
            content_type="application/json",
        )

        with assert_auth_error(
            self, AuthCredentialError, "credential_rejected"
        ) as caught:
            self.backend.user_data("anyoauth-access-token")

        self.assertEqual(caught.exception.stage, "user_info")
        self.assertEqual(caught.exception.provider_code, "invalid_token")
        self.assertNotIn("anyoauth-access-token", str(caught.exception))
        self.assertNotIn("anyoauth-access-token", caught.exception.detail)

    def test_email_verified_mapping(self) -> None:
        self.assertTrue(self.backend.get_email_verified({"emailVerified": True}))
        self.assertFalse(self.backend.get_email_verified({"emailVerified": False}))
        self.assertFalse(self.backend.get_email_verified({}))
        self.assertFalse(self.backend.get_email_verified({"emailVerified": "true"}))
