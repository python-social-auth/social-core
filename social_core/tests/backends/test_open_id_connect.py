# Keep this shared module cohesive for protocol regression review.
# OIDC policy and freshness regressions share one token fixture.
# pylint: disable=too-many-lines
from __future__ import annotations

import copy
import datetime as dt
import json
import unittest
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast
from unittest.mock import patch

import jwt
import responses
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)

from social_core.backends.open_id_connect import OpenIdConnectAuth
from social_core.exceptions import (
    AuthConfigurationError,
    AuthCredentialError,
    AuthResponseError,
    AuthSessionError,
)
from social_core.tests.exception_helpers import assert_auth_error
from social_core.tests.models import TestStorage, User
from social_core.tests.strategy import TestStrategy
from social_core.utils import get_querystring, module_member, parse_qs

from .oauth import BaseAuthUrlTestMixin
from .open_id_connect import (
    PARTIAL_ID_TOKEN_KEY,
    STORED_ID_TOKEN_CONTEXT_KEY,
    OpenIdConnectTest,
)
from .open_id_connect_nonce import OpenIdConnectNonceAssertionsMixin

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

CLIENT_PRIVATE_KEY = (Path(__file__).parents[1] / "testkey.pem").read_text()
CLIENT_PUBLIC_KEY = cast(
    "RSAPublicKey",
    load_pem_private_key(CLIENT_PRIVATE_KEY.encode(), None).public_key(),
)
CLIENT_SECRET = "a-secret-key-of-at-least-32-bytes"


def decode_id_token_context(id_token: str) -> dict:
    claims = jwt.decode(id_token, options={"verify_signature": False})
    return {
        claim: claims[claim]
        for claim in ("iss", "sub", "aud", "auth_time", "nonce")
        if claim in claims
    }


class OpenIdConnectPkceAssertionsCapable(Protocol):
    backend: OpenIdConnectAuth

    def assertEqual(self, first, second, msg=None) -> None: ...

    def assertIsNone(self, obj, msg=None) -> None: ...

    def assertIsNotNone(self, obj, msg=None) -> None: ...


class OpenIdConnectPkceAssertionsMixin:
    backend: OpenIdConnectAuth

    def assert_pkce_enabled(self: OpenIdConnectPkceAssertionsCapable) -> None:
        auth_request = next(
            r.request
            for r in responses.calls
            if cast("str", r.request.url).startswith(self.backend.authorization_url())
        )
        code_challenge = get_querystring(cast("str", auth_request.url)).get(
            "code_challenge"
        )
        code_challenge_method = get_querystring(cast("str", auth_request.url)).get(
            "code_challenge_method"
        )

        self.assertIsNotNone(code_challenge)
        self.assertEqual(code_challenge_method, "S256")

        auth_complete = next(
            r.request
            for r in responses.calls
            if cast("str", r.request.url).startswith(self.backend.access_token_url())
        )
        code_verifier = parse_qs(auth_complete.body).get("code_verifier")

        self.assertEqual(
            self.backend.generate_code_challenge(code_verifier, code_challenge_method),
            code_challenge,
        )

    def assert_pkce_disabled(self: OpenIdConnectPkceAssertionsCapable) -> None:
        auth_request = next(
            r.request
            for r in responses.calls
            if cast("str", r.request.url).startswith(self.backend.authorization_url())
        )
        auth_query = get_querystring(cast("str", auth_request.url))

        self.assertIsNone(auth_query.get("code_challenge"))
        self.assertIsNone(auth_query.get("code_challenge_method"))

        auth_complete = next(
            r.request
            for r in responses.calls
            if cast("str", r.request.url).startswith(self.backend.access_token_url())
        )

        self.assertIsNone(parse_qs(auth_complete.body).get("code_verifier"))


class BaseOpenIdConnectTest(
    OpenIdConnectTest,
    BaseAuthUrlTestMixin,
    OpenIdConnectPkceAssertionsMixin,
    OpenIdConnectNonceAssertionsMixin,
):
    backend_path = "social_core.backends.open_id_connect.OpenIdConnectAuth"
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"

    def extra_settings(self):
        settings = super().extra_settings()
        settings.update(
            {
                "SOCIAL_AUTH_OIDC_OIDC_ENDPOINT": "https://example.com/oidc",
            }
        )
        return settings

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            "GET",
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps({"preferred_username": self.expected_username}),
            content_type="text/json",
        )

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()

    def test_partial_pipeline_saves_validated_claims(self) -> None:
        resume = self.resume_partial_pipeline
        with patch.object(self, "resume_partial_pipeline", side_effect=resume) as mock:
            self.do_partial_pipeline()
        saved = [c.args[0].kwargs.get(PARTIAL_ID_TOKEN_KEY) for c in mock.mock_calls]
        self.assertEqual(saved, [self.backend.id_token] * 2)

    def test_partial_pipeline_before_details_and_uid(self) -> None:
        self.pipeline_settings()
        pipeline = list(self.strategy.get_pipeline(self.backend))
        pipeline.remove("social_core.tests.pipeline.ask_for_password")
        pipeline.insert(0, "social_core.tests.pipeline.ask_for_password")
        self.strategy.set_settings(
            {"SOCIAL_AUTH_PIPELINE": pipeline, "SOCIAL_AUTH_OIDC_ID_KEY": "custom_id"}
        )
        get_id_token = self.get_id_token

        def token_with_profile(*args, **kwargs):
            return {
                **get_id_token(*args, **kwargs),
                "custom_id": "token-only-id",
                "email": "token@example.com",
            }

        with (
            patch.object(self, "pipeline_settings"),
            patch.object(self, "get_id_token", side_effect=token_with_profile),
        ):
            user = self.do_partial_pipeline()

        self.assertEqual(user.email, "token@example.com")
        self.assertEqual(user.social[0].uid, "token-only-id")

    def test_partial_pipeline_after_token_expires(self) -> None:
        resume = self.resume_partial_pipeline

        def resume_after_expiration(partial):
            claims = partial.kwargs[PARTIAL_ID_TOKEN_KEY]
            expired_time = dt.datetime.fromtimestamp(
                claims["exp"] + self.backend.ID_TOKEN_MAX_AGE + 1,
                dt.UTC,
            )
            with (
                patch("jwt.api_jwt.datetime") as jwt_datetime,
                patch("social_core.backends.open_id_connect.dt") as oidc_datetime,
            ):
                jwt_datetime.now.return_value = expired_time
                oidc_datetime.datetime.now.return_value = expired_time
                return resume(partial)

        with patch.object(
            self, "resume_partial_pipeline", side_effect=resume_after_expiration
        ):
            self.do_partial_pipeline()

    def test_partial_pipeline_without_saved_claims_rejects_token(self) -> None:
        resume = self.resume_partial_pipeline

        def resume_without_claims(partial):
            if "password" in partial.kwargs:
                partial.kwargs.pop(PARTIAL_ID_TOKEN_KEY, None)
            return resume(partial)

        with (
            patch.object(
                self, "resume_partial_pipeline", side_effect=resume_without_claims
            ),
            assert_auth_error(self, AuthResponseError, "invalid_claim"),
        ):
            self.do_partial_pipeline()

    def test_pipeline_does_not_trust_caller_supplied_claims(self) -> None:
        user = self.do_login()
        social = user.social[0]
        claims = self.backend.id_token
        self.backend.id_token = None

        with assert_auth_error(self, AuthResponseError, "invalid_claim") as error:
            self.backend.pipeline(
                ["social_core.pipeline.social_auth.load_extra_data"],
                user=user,
                uid=social.uid,
                social=social,
                details={},
                response={"id_token": social.extra_data["id_token"]},
                **{PARTIAL_ID_TOKEN_KEY: claims},
            )
        self.assertEqual(error.exception.stage, "pipeline")
        self.assertEqual(error.exception.public_metadata()["error_stage"], "pipeline")

    def test_pkce_disabled_by_default(self) -> None:
        self.do_login()
        self.assert_pkce_disabled()

    def test_pkce_can_be_enabled_by_setting(self) -> None:
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                f"SOCIAL_AUTH_{self.name}_USE_PKCE": True,
            }
        )

        self.do_login()

        self.assert_pkce_enabled()

    def assert_client_assertion_sent(
        self,
        grant_type: str,
        audience: str = "https://example.com",
        key: RSAPublicKey | str = CLIENT_PUBLIC_KEY,
        algorithm: str = "RS256",
    ) -> None:
        request = next(
            call.request
            for call in responses.calls
            if call.request.url == "https://example.com/oidc/token"
            and parse_qs(call.request.body)["grant_type"] == grant_type
        )
        body = parse_qs(request.body)
        # check that client_secret is not in the request.
        self.assertNotIn("Authorization", request.headers)
        self.assertNotIn("client_secret", body)
        self.assertEqual(body["client_id"], "a-key")
        self.assertEqual(
            body["client_assertion_type"],
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        )
        claims = jwt.decode(
            body["client_assertion"],
            key,
            algorithms=[algorithm],
            audience=audience,
        )
        self.assertEqual(claims["iss"], "a-key")
        self.assertEqual(claims["sub"], "a-key")
        self.assertEqual(claims["aud"], audience)
        self.assertEqual(claims["exp"] - claims["iat"], 300)

    def test_private_key_jwt_login(self) -> None:
        """The client authenticates with a signed assertion and never sends its secret."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
            }
        )

        self.do_login()

        self.assert_client_assertion_sent("authorization_code")
        self.assert_pkce_disabled()

    def test_private_key_jwt_login_with_pkce(self) -> None:
        """The signed assertion is sent together with the PKCE code verifier."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
                "SOCIAL_AUTH_OIDC_USE_PKCE": True,
            }
        )

        self.do_login()

        self.assert_client_assertion_sent("authorization_code")
        self.assert_pkce_enabled()

    def test_private_key_jwt_login_with_custom_audience(self) -> None:
        """A custom audience changes the assertion but not the ID token validation."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_AUDIENCE": "https://example.com/oidc/token",
            }
        )

        self.do_login()

        self.assert_client_assertion_sent(
            "authorization_code", audience="https://example.com/oidc/token"
        )

    def test_private_key_jwt_refresh(self) -> None:
        """Token refreshes use a signed assertion too, not the client secret."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
            }
        )
        social = self.login_for_refresh()

        self.refresh_social(social, self.refresh_response())

        self.assert_client_assertion_sent("refresh_token")
        self.assertEqual(social.extra_data["access_token"], "refreshed-access-token")

    def test_client_secret_jwt_login(self) -> None:
        """The client proves it knows its secret with an HMAC and never sends it."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_SECRET": CLIENT_SECRET,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "client_secret_jwt",
            }
        )

        self.do_login()

        self.assert_client_assertion_sent(
            "authorization_code", key=CLIENT_SECRET, algorithm="HS256"
        )

    def test_client_secret_jwt_refresh(self) -> None:
        """Token refreshes use the HMAC too and never send the secret."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_SECRET": CLIENT_SECRET,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "client_secret_jwt",
            }
        )
        social = self.login_for_refresh()

        self.refresh_social(social, self.refresh_response())

        self.assert_client_assertion_sent(
            "refresh_token", key=CLIENT_SECRET, algorithm="HS256"
        )

    def test_client_secret_jwt_with_unusable_secret(self) -> None:
        """A missing or unusable secret is reported with its own setting name."""
        for desc, key, code in (
            ("missing", None, "missing_setting"),
            ("not a string", 42, "invalid_setting"),  # TypeError
        ):
            with self.subTest(desc):
                self.strategy.set_settings(
                    {
                        **self.extra_settings(),
                        "SOCIAL_AUTH_OIDC_SECRET": key,
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "client_secret_jwt",
                    }
                )

                with assert_auth_error(self, AuthConfigurationError, code) as error:
                    self.do_login()

                self.assertEqual(error.exception.parameter, "SECRET")

    def test_public_client_sends_only_client_id(self) -> None:
        """With the none method logins and refreshes carry no client authentication."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_SECRET": None,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "none",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": None,
                "SOCIAL_AUTH_OIDC_USE_PKCE": True,
            }
        )
        social = self.login_for_refresh()

        self.refresh_social(social, self.refresh_response())

        requests = [
            call.request
            for call in responses.calls
            if call.request.url == "https://example.com/oidc/token"
        ]
        login, refresh = (parse_qs(request.body) for request in requests)
        self.assertEqual(login["grant_type"], "authorization_code")
        self.assertIn("code_verifier", login)
        self.assertEqual(refresh["grant_type"], "refresh_token")
        for request, body in zip(requests, (login, refresh), strict=True):
            self.assertEqual(body["client_id"], "a-key")
            self.assertNotIn("client_secret", body)
            self.assertNotIn("client_assertion", body)
            self.assertNotIn("Authorization", request.headers)
        self.assertNotIn(
            "client_secret", self.backend.refresh_token_params("refresh-token")
        )

    def test_public_client_without_pkce(self) -> None:
        """The none method requires PKCE, so the login is stopped without it."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_SECRET": None,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "none",
                "SOCIAL_AUTH_OIDC_USE_PKCE": False,
            }
        )

        with assert_auth_error(
            self, AuthConfigurationError, "invalid_setting"
        ) as error:
            self.do_login()

        self.assertEqual(error.exception.parameter, "USE_PKCE")
        self.assertNotIn(
            "https://example.com/oidc/token",
            [call.request.url for call in responses.calls],
        )

    def test_public_client_with_configured_key(self) -> None:
        """The none method contradicts a configured key, so the login is stopped."""
        for key_setting, key in (
            ("SECRET", CLIENT_SECRET),
            ("TOKEN_ENDPOINT_AUTH_PRIVATE_KEY", CLIENT_PRIVATE_KEY),
        ):
            with self.subTest(key_setting):
                self.strategy.set_settings(
                    {
                        **self.extra_settings(),
                        "SOCIAL_AUTH_OIDC_SECRET": None,
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "none",
                        "SOCIAL_AUTH_OIDC_USE_PKCE": True,
                        f"SOCIAL_AUTH_OIDC_{key_setting}": key,
                    }
                )

                with assert_auth_error(
                    self, AuthConfigurationError, "invalid_setting"
                ) as error:
                    self.do_login()

                self.assertEqual(error.exception.parameter, key_setting)

    def test_unknown_client_authentication_method(self) -> None:
        """A mistyped method stops the login instead of sending the client secret."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_SECRET": CLIENT_SECRET,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "client-secret-jwt",
            }
        )

        with assert_auth_error(
            self, AuthConfigurationError, "invalid_setting"
        ) as error:
            self.do_login()

        self.assertEqual(error.exception.parameter, "TOKEN_ENDPOINT_AUTH_METHOD")
        self.assertNotIn(
            "https://example.com/oidc/token",
            [call.request.url for call in responses.calls],
        )

    def test_client_assertion_is_single_use(self) -> None:
        """Every assertion has its own jti, so the provider can reject replayed ones."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
            }
        )

        first, second = (
            jwt.decode(
                self.backend.auth_complete_params()["client_assertion"],
                options={"verify_signature": False},
            )
            for _ in range(2)
        )

        self.assertNotEqual(first["jti"], second["jti"])

    def test_client_assertion_key_id(self) -> None:
        """The configured key ID tells the provider which public key to verify with."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_KEY_ID": "key-1",
            }
        )

        header = jwt.get_unverified_header(
            self.backend.auth_complete_params()["client_assertion"]
        )

        self.assertEqual(header["kid"], "key-1")

    def test_client_assertion_signing_algorithm(self) -> None:
        """The assertion is signed with the configured algorithm."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_SIGNING_ALG": "PS256",
            }
        )

        header = jwt.get_unverified_header(
            self.backend.auth_complete_params()["client_assertion"]
        )

        self.assertEqual(header["alg"], "PS256")

    def test_client_assertion_with_unknown_signing_algorithm(self) -> None:
        """An unknown algorithm is not reported as a private key error."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_SIGNING_ALG": "RS257",
            }
        )

        with assert_auth_error(
            self, AuthConfigurationError, "invalid_setting"
        ) as error:
            self.backend.auth_complete_params()

        self.assertEqual(error.exception.parameter, "TOKEN_ENDPOINT_AUTH_SIGNING_ALG")

    def test_client_assertion_with_mismatched_algorithm(self) -> None:
        """A key cannot be used with an algorithm meant for another type of key."""
        for method, key_setting, key, algorithm in (
            (
                "private_key_jwt",
                "TOKEN_ENDPOINT_AUTH_PRIVATE_KEY",
                CLIENT_PRIVATE_KEY,
                "HS256",
            ),
            ("client_secret_jwt", "SECRET", CLIENT_SECRET, "RS256"),
            ("client_secret_jwt", "SECRET", CLIENT_SECRET, "ES256"),  # ValueError
        ):
            with self.subTest(method=method, algorithm=algorithm):
                self.strategy.set_settings(
                    {
                        **self.extra_settings(),
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": method,
                        f"SOCIAL_AUTH_OIDC_{key_setting}": key,
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_SIGNING_ALG": algorithm,
                    }
                )

                with assert_auth_error(
                    self, AuthConfigurationError, "invalid_setting"
                ) as error:
                    self.backend.auth_complete_params()

                self.assertEqual(error.exception.parameter, key_setting)

    def test_client_assertion_lifetime(self) -> None:
        """The assertion expires after the configured number of seconds."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
                "SOCIAL_AUTH_OIDC_CLIENT_ASSERTION_LIFETIME": 60,
            }
        )

        claims = jwt.decode(
            self.backend.auth_complete_params()["client_assertion"],
            options={"verify_signature": False},
        )

        self.assertEqual(claims["exp"] - claims["iat"], 60)

    def test_client_assertion_with_invalid_lifetime(self) -> None:
        """Only a positive whole number of seconds is accepted as lifetime."""
        for lifetime in (0, -1, True, "60", None):
            with self.subTest(lifetime=lifetime):
                self.strategy.set_settings(
                    {
                        **self.extra_settings(),
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
                        "SOCIAL_AUTH_OIDC_CLIENT_ASSERTION_LIFETIME": lifetime,
                    }
                )

                with assert_auth_error(
                    self, AuthConfigurationError, "invalid_setting"
                ) as error:
                    self.backend.auth_complete_params()

                self.assertEqual(error.exception.parameter, "CLIENT_ASSERTION_LIFETIME")

    def test_private_key_jwt_login_without_private_key(self) -> None:
        """A missing private key stops the login before the token request is sent."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
            }
        )

        with assert_auth_error(
            self, AuthConfigurationError, "missing_setting"
        ) as error:
            self.do_login()

        self.assertEqual(error.exception.parameter, "TOKEN_ENDPOINT_AUTH_PRIVATE_KEY")
        self.assertEqual(error.exception.stage, "token_exchange")
        self.assertNotIn(
            "https://example.com/oidc/token",
            [call.request.url for call in responses.calls],
        )

    def test_private_key_jwt_refresh_without_private_key(self) -> None:
        """A missing private key is reported as a refresh error during a refresh."""
        social = self.login_for_refresh()
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
            }
        )

        with assert_auth_error(
            self, AuthConfigurationError, "missing_setting"
        ) as error:
            self.refresh_social(social, self.refresh_response())

        self.assertEqual(error.exception.parameter, "TOKEN_ENDPOINT_AUTH_PRIVATE_KEY")
        self.assertEqual(error.exception.stage, "refresh")

    def test_client_assertion_with_invalid_private_key(self) -> None:
        """A key that cannot sign is reported as an invalid setting."""
        public_key = CLIENT_PUBLIC_KEY.public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        for desc, key in (
            ("not a key", "not-a-key"),  # PyJWTError
            ("not a string", 42),  # TypeError
            ("public key", public_key.decode()),  # AttributeError
        ):
            with self.subTest(desc):
                self.strategy.set_settings(
                    {
                        **self.extra_settings(),
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": key,
                    }
                )

                with assert_auth_error(
                    self, AuthConfigurationError, "invalid_setting"
                ) as error:
                    self.backend.auth_complete_params()

                self.assertEqual(
                    error.exception.parameter, "TOKEN_ENDPOINT_AUTH_PRIVATE_KEY"
                )

    def test_client_assertion_with_non_text_settings(self) -> None:
        """A setting that must be text is not reported as a private key error."""
        for text_setting, value in (
            ("KEY", None),
            ("KEY", 1234),
            ("TOKEN_ENDPOINT_AUTH_KEY_ID", 1234),
            ("TOKEN_ENDPOINT_AUTH_AUDIENCE", 1234),
            ("TOKEN_ENDPOINT_AUTH_SIGNING_ALG", ["RS256"]),
        ):
            with self.subTest(text_setting, value=value):
                self.strategy.set_settings(
                    {
                        **self.extra_settings(),
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                        "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
                        f"SOCIAL_AUTH_OIDC_{text_setting}": value,
                    }
                )

                with assert_auth_error(
                    self, AuthConfigurationError, "invalid_setting"
                ) as error:
                    self.backend.auth_complete_params()

                self.assertEqual(error.exception.parameter, text_setting)
                # set_settings keeps earlier values, so clear this one
                self.strategy.set_settings({f"SOCIAL_AUTH_OIDC_{text_setting}": None})

    def test_client_assertion_keeps_provider_errors(self) -> None:
        """A provider without an issuer is not reported as a private key error."""
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "private_key_jwt",
                "SOCIAL_AUTH_OIDC_TOKEN_ENDPOINT_AUTH_PRIVATE_KEY": CLIENT_PRIVATE_KEY,
            }
        )

        with (
            patch.object(self.backend, "oidc_config", return_value={}),
            assert_auth_error(self, AuthResponseError, "missing_claim") as error,
        ):
            self.backend.auth_complete_params()

        self.assertEqual(error.exception.stage, "token_exchange")

    def assert_refresh_rejected(self, body: str, code: str) -> None:
        social = self.login_for_refresh()
        original_extra_data = copy.deepcopy(social.extra_data)

        with assert_auth_error(self, AuthResponseError, code) as error:
            self.refresh_social(social, body)

        self.assertEqual(error.exception.stage, "refresh")
        self.assertEqual(error.exception.public_metadata()["error_stage"], "refresh")
        self.assertEqual(social.extra_data, original_extra_data)

    def assert_refresh_requires_reauthentication(self, social) -> None:
        original_extra_data = copy.deepcopy(social.extra_data)

        with self.assertRaises(AuthCredentialError):
            self.refresh_social(social, self.refresh_response())

        self.assertEqual(social.extra_data, original_extra_data)

    def test_refresh_without_id_token_preserves_id_token(self) -> None:
        social = self.login_for_refresh()
        original_id_token = social.extra_data["id_token"]
        original_context = decode_id_token_context(original_id_token)
        self.assertEqual(
            social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY],
            original_context,
        )

        self.refresh_social(
            social,
            json.dumps(
                {
                    "access_token": "refreshed-access-token",
                    "token_type": "bearer",
                }
            ),
        )

        self.assertEqual(social.extra_data["access_token"], "refreshed-access-token")
        self.assertEqual(social.extra_data["id_token"], original_id_token)
        self.assertEqual(
            social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY],
            original_context,
        )

    def test_refresh_retains_original_claims_across_refreshes(self) -> None:
        auth_time = 1_700_000_000
        social = self.login_for_refresh(auth_time=auth_time)
        original_context = copy.deepcopy(social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY])

        first_body = self.refresh_response()
        self.refresh_social(social, first_body)

        self.assertEqual(social.extra_data["access_token"], "refreshed-access-token")
        self.assertEqual(
            social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY],
            original_context,
        )
        self.assertEqual(
            social.extra_data["id_token"],
            json.loads(first_body)["id_token"],
        )

        second_body = self.prepare_access_token_body(
            access_token="second-refreshed-access-token",  # ruff: ignore[hardcoded-password-argument]
            nonce=original_context["nonce"],
            auth_time=auth_time,
        )
        self.refresh_social(social, second_body)

        self.assertEqual(
            social.extra_data["access_token"],
            "second-refreshed-access-token",
        )
        self.assertEqual(
            social.extra_data["id_token"],
            json.loads(second_body)["id_token"],
        )
        self.assertEqual(
            social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY],
            original_context,
        )

    def test_refresh_rejects_missing_access_token(self) -> None:
        body = self.prepare_access_token_body(
            access_token=None,
            include_nonce=False,
        )
        self.assert_refresh_rejected(
            body,
            "missing_claim",
        )

    def test_refresh_rejects_non_object_json_without_updating_credentials(self) -> None:
        self.assert_refresh_rejected("[]", "malformed_response")

    def test_refresh_does_not_persist_unvalidated_id_token(self) -> None:
        social = self.login_for_refresh()
        original_extra_data = copy.deepcopy(social.extra_data)

        with (
            patch.object(
                type(self.backend),
                "validate_and_return_refresh_id_token",
                return_value=None,
            ),
            assert_auth_error(self, AuthResponseError, "invalid_claim") as error,
        ):
            self.refresh_social(social, self.refresh_response())

        self.assertEqual(error.exception.stage, "refresh")
        self.assertEqual(error.exception.public_metadata()["error_stage"], "refresh")
        self.assertEqual(social.extra_data, original_extra_data)

    def test_refresh_rejects_invalid_signature(self) -> None:
        self.assert_refresh_rejected(
            self.refresh_response(tamper_message=True),
            "invalid_signature",
        )

    def test_refresh_rejects_expired_id_token(self) -> None:
        expiration_datetime = dt.datetime.now(dt.UTC) - dt.timedelta(days=1)
        self.assert_refresh_rejected(
            self.refresh_response(expiration_datetime=expiration_datetime),
            "response_expired",
        )

    def test_refresh_rejects_stale_issue_time(self) -> None:
        issue_datetime = dt.datetime.now(dt.UTC) - dt.timedelta(
            seconds=self.backend.ID_TOKEN_MAX_AGE * 2,
        )
        self.assert_refresh_rejected(
            self.refresh_response(issue_datetime=issue_datetime),
            "response_expired",
        )

    def test_refresh_rejects_missing_expiration(self) -> None:
        self.assert_refresh_rejected(
            self.refresh_response(exclude_claims=("exp",)),
            "missing_claim",
        )

    def test_refresh_rejects_changed_audience_set(self) -> None:
        self.assert_refresh_rejected(
            self.refresh_response(client_key=[self.client_key, "another-audience"]),
            "invalid_claim",
        )

    def test_refresh_accepts_reordered_audience_set(self) -> None:
        social = self.login_for_refresh(
            client_key=[self.client_key, "another-audience"],
        )

        self.refresh_social(
            social,
            self.refresh_response(
                client_key=["another-audience", self.client_key],
                authorized_party=self.client_key,
            ),
        )

        self.assertEqual(social.extra_data["access_token"], "refreshed-access-token")

    def test_refresh_rejects_missing_azp_for_multiple_audiences(self) -> None:
        self.assert_refresh_rejected(
            self.refresh_response(
                client_key=[self.client_key, "another-audience"],
                include_azp=False,
            ),
            "invalid_claim",
        )

    def test_refresh_rejects_invalid_azp(self) -> None:
        self.assert_refresh_rejected(
            self.refresh_response(authorized_party="another-audience"),
            "invalid_claim",
        )

    def test_refresh_accepts_added_azp(self) -> None:
        social = self.login_for_refresh(include_azp=False)

        self.refresh_social(social, self.refresh_response())

        self.assertEqual(social.extra_data["access_token"], "refreshed-access-token")

    def test_refresh_accepts_omitted_azp(self) -> None:
        social = self.login_for_refresh()

        self.refresh_social(
            social,
            self.refresh_response(include_azp=False),
        )

        self.assertEqual(social.extra_data["access_token"], "refreshed-access-token")

    def test_refresh_rejects_changed_subject(self) -> None:
        self.assert_refresh_rejected(
            self.refresh_response(subject="different-subject"),
            "invalid_claim",
        )

    def test_refresh_rejects_changed_auth_time(self) -> None:
        social = self.login_for_refresh(auth_time=1_700_000_000)
        original_extra_data = copy.deepcopy(social.extra_data)

        with assert_auth_error(self, AuthResponseError, "invalid_claim"):
            self.refresh_social(
                social,
                self.refresh_response(auth_time=1_700_000_001),
            )

        self.assertEqual(social.extra_data, original_extra_data)

    def test_refresh_rejects_changed_nonce(self) -> None:
        self.assert_refresh_rejected(
            self.prepare_access_token_body(
                access_token="refreshed-access-token",  # ruff: ignore[hardcoded-password-argument]
                nonce="different-nonce",
            ),
            "invalid_claim",
        )

    def test_refresh_without_context_establishes_new_baseline(self) -> None:
        social = self.login_for_refresh()
        social.extra_data.pop("id_token")
        social.extra_data.pop(STORED_ID_TOKEN_CONTEXT_KEY)

        self.refresh_social(
            social,
            self.refresh_response(subject="migrated-subject"),
        )
        self.assertEqual(
            social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY]["sub"],
            "migrated-subject",
        )
        migrated_extra_data = copy.deepcopy(social.extra_data)

        with assert_auth_error(self, AuthResponseError, "invalid_claim"):
            self.refresh_social(
                social,
                self.refresh_response(subject="another-subject"),
            )

        self.assertEqual(social.extra_data, migrated_extra_data)

    def test_refresh_requires_reauthentication_for_incomplete_context(self) -> None:
        social = self.login_for_refresh()
        social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY].pop("sub")

        self.assert_refresh_requires_reauthentication(social)

    def test_max_age_requires_signed_recent_auth_time(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_OIDC_MAX_AGE": 0})
        requested_at = int(dt.datetime.now(dt.UTC).timestamp())
        with patch.object(
            self.backend, "_oauth2_transaction", {"timestamp": requested_at}
        ):
            self.backend.validate_max_age({"auth_time": requested_at})
            with assert_auth_error(self, AuthResponseError, "missing_claim"):
                self.backend.validate_max_age({})
            with assert_auth_error(self, AuthResponseError, "response_expired"):
                self.backend.validate_max_age({"auth_time": requested_at - 30})
        with (
            patch.object(self.backend, "_oauth2_transaction", None),
            assert_auth_error(self, AuthSessionError, "session_context_missing"),
        ):
            self.backend.validate_max_age({"auth_time": requested_at})

    def test_extra_arguments_strength_is_enforced(self) -> None:
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_OIDC_AUTH_EXTRA_ARGUMENTS": {
                    "max_age": "0",
                    "acr_values": "strong",
                }
            }
        )
        url = self.backend.auth_url()
        state = get_querystring(url)["state"]
        transaction = self.strategy.session_get(self.backend.transaction_key(state))
        assert isinstance(transaction, dict)
        self.assertEqual(transaction["oidc_requested_max_age"], 0)
        self.assertEqual(transaction["oidc_requested_acr_values"], "strong")
        with patch.object(self.backend, "_oauth2_transaction", transaction):
            self.backend.validate_acr({"acr": "strong"})
            with assert_auth_error(self, AuthResponseError, "invalid_claim"):
                self.backend.validate_acr({"acr": "weak"})
            self.backend.validate_max_age({"auth_time": transaction["timestamp"]})
            with assert_auth_error(self, AuthResponseError, "response_expired"):
                self.backend.validate_max_age(
                    {"auth_time": transaction["timestamp"] - 30}
                )

    def test_auth_url_rejects_invalid_extra_strength_parameters(self) -> None:
        for arguments, parameter in (
            ({"max_age": "invalid"}, "max_age"),
            ({"max_age": "-1"}, "max_age"),
            ({"acr_values": "   "}, "acr_values"),
        ):
            with self.subTest(arguments=arguments):
                self.strategy.set_settings(
                    {"SOCIAL_AUTH_OIDC_AUTH_EXTRA_ARGUMENTS": arguments}
                )
                with assert_auth_error(
                    self, AuthConfigurationError, "invalid_setting"
                ) as error:
                    self.backend.auth_url()
                self.assertEqual(error.exception.parameter, parameter)

    def test_auth_url_rejects_lost_transaction(self) -> None:
        with (
            patch.object(self.strategy, "session_get", return_value=None),
            assert_auth_error(self, AuthSessionError, "session_context_missing"),
        ):
            self.backend.auth_url()

    def test_prepare_auth_handles_missing_association_context(self) -> None:
        self.backend.prepare_auth()
        with (
            patch.object(self.backend, "ASSOCIATION_ONLY", True),
            patch.object(self.strategy, "session_get", return_value=None),
        ):
            self.backend.prepare_auth(user=User("owner"))

    def test_association_timestamp_persists_with_copy_on_read_session(self) -> None:
        session_get = self.strategy.session_get

        def copied_session_get(key, default=None):
            return copy.deepcopy(session_get(key, default))

        with (
            patch.object(self.backend, "ASSOCIATION_ONLY", True),
            patch.object(self.strategy, "session_get", side_effect=copied_session_get),
        ):
            self.backend.prepare_auth(user=User("owner"))
        context = session_get(f"{self.backend.name}_state")
        assert isinstance(context, dict)
        self.assertIsInstance(context["timestamp"], int)

    def test_max_age_accepts_fractional_and_rejects_future_auth_time(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_OIDC_MAX_AGE": 60})
        requested_at = int(dt.datetime.now(dt.UTC).timestamp())
        with patch.object(
            self.backend, "_oauth2_transaction", {"timestamp": requested_at}
        ):
            self.backend.validate_max_age({"auth_time": requested_at - 0.5})
            with assert_auth_error(self, AuthResponseError, "response_not_yet_valid"):
                self.backend.validate_max_age({"auth_time": requested_at + 30.0})
            with assert_auth_error(self, AuthResponseError, "response_not_yet_valid"):
                self.backend.validate_max_age({"auth_time": 10**1000})


class ExampleOpenIdConnectAuth(OpenIdConnectAuth):
    name = "example123"
    OIDC_ENDPOINT = "https://example.com/oidc"


class OpenIdConnectPkceEnabledByDefault(ExampleOpenIdConnectAuth):
    name = "example123-pkce-default"
    DEFAULT_USE_PKCE = True


class ExampleOpenIdConnectTest(OpenIdConnectTest):
    backend_path = (
        "social_core.tests.backends.test_open_id_connect.ExampleOpenIdConnectAuth"
    )
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"

    def setUp(self) -> None:
        super().setUp()
        self.userinfo_response = {"preferred_username": self.expected_username}

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps(self.userinfo_response),
            content_type="text/json",
        )

    def test_everything_works(self) -> None:
        self.do_login()

    def test_malformed_id_token_raises_auth_token_error(self) -> None:
        with self.assertRaises(AuthResponseError) as context:
            self.backend.validate_and_return_id_token("malformed", "access-token")

        self.assertIsInstance(context.exception.__cause__, jwt.PyJWTError)

    def test_user_id_comes_from_id_token_when_userinfo_omits_sub(self) -> None:
        user = self.do_login()

        self.assertEqual(user.social[0].uid, "1234")

    def test_missing_id_token_subject_raises_error(self) -> None:
        self.authtoken_raised(
            "missing_claim",
            exclude_claims=("sub",),
        )

    def test_missing_id_token_expiration_raises_error(self) -> None:
        self.authtoken_raised(
            "missing_claim",
            exclude_claims=("exp",),
        )

    def test_missing_id_token_issue_time_raises_error(self) -> None:
        self.access_token_kwargs = {"exclude_claims": ("iat",)}
        with self.assertRaises(AuthResponseError) as caught:
            self.do_login()
        self.assertEqual(caught.exception.code, "missing_claim")
        self.assertEqual(caught.exception.claim, "iat")
        self.assertEqual(caught.exception.stage, "token_validation")
        self.assertEqual(caught.exception.recovery, "contact_administrator")

    def test_matching_userinfo_sub_succeeds(self) -> None:
        self.userinfo_response["sub"] = "1234"

        user = self.do_login()

        self.assertEqual(user.social[0].uid, "1234")

    def test_mismatched_userinfo_sub_raises_error(self) -> None:
        self.userinfo_response["sub"] = "not-validated-subject"

        with assert_auth_error(self, AuthResponseError, "invalid_claim") as caught:
            self.do_login()

        error = caught.exception
        self.assertEqual(error.stage, "user_info")
        self.assertEqual(error.claim, "sub")
        self.assertEqual(error.context, {"reason": "userinfo_subject_mismatch"})

    def test_missing_access_token_response_raises_token_error(self) -> None:
        self.authtoken_raised(
            "missing_claim",
            access_token=None,
        )


class ExampleOpenIdConnectPkceEnabledByDefaultTest(
    OpenIdConnectTest, OpenIdConnectPkceAssertionsMixin
):
    backend_path = "social_core.tests.backends.test_open_id_connect.OpenIdConnectPkceEnabledByDefault"
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps({"preferred_username": self.expected_username}),
            content_type="text/json",
        )

    def test_everything_works(self) -> None:
        self.do_login()

    def test_pkce_enabled_by_backend_default(self) -> None:
        self.do_login()
        self.assert_pkce_enabled()

    def test_pkce_can_be_disabled_by_setting(self) -> None:
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                f"SOCIAL_AUTH_{self.name}_USE_PKCE": False,
            }
        )

        self.do_login()

        self.assert_pkce_disabled()


class OpenIdConnectAuthNoValidateAtHash(ExampleOpenIdConnectAuth):
    VALIDATE_AT_HASH = False


class ExampleOpenIdConnectNoValidateAtHashTest(OpenIdConnectTest):
    backend_path = "social_core.tests.backends.test_open_id_connect.OpenIdConnectAuthNoValidateAtHash"
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"
    allow_invalid_at_hash = True

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps({"preferred_username": self.expected_username}),
            content_type="text/json",
        )

    def test_everything_works(self) -> None:
        self.do_login()


class OpenIdConnectCustomAtHash(ExampleOpenIdConnectAuth):
    CUSTOM_AT_HASH_ALGO = "SHA512"


class ExampleOpenIdConnectCustomAtHashTest(OpenIdConnectTest):
    backend_path = (
        "social_core.tests.backends.test_open_id_connect.OpenIdConnectCustomAtHash"
    )
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps({"preferred_username": self.expected_username}),
            content_type="text/json",
        )

    def prepare_access_token_body(
        self,
        client_key=None,
        tamper_message=False,
        expiration_datetime=None,
        kid=None,
        issue_datetime=None,
        nonce=None,
        issuer=None,
        at_hash=None,
        subject=None,
        access_token: str | None = "foobar",  # ruff: ignore[hardcoded-password-parameter-default]
        refresh_token: str | None = None,
        include_nonce: bool = True,
        auth_time: int | None = None,
        include_azp: bool = True,
        authorized_party: str | None = None,
        exclude_claims: tuple[str, ...] = (),
    ):
        if at_hash is None and access_token is not None:
            at_hash = OpenIdConnectAuth.calc_at_hash(access_token, "RS256", "sha512")
        return super().prepare_access_token_body(
            client_key=client_key,
            tamper_message=tamper_message,
            expiration_datetime=expiration_datetime,
            kid=kid,
            issue_datetime=issue_datetime,
            nonce=nonce,
            issuer=issuer,
            at_hash=at_hash,
            subject=subject,
            access_token=access_token,
            refresh_token=refresh_token,
            include_nonce=include_nonce,
            auth_time=auth_time,
            include_azp=include_azp,
            authorized_party=authorized_party,
            exclude_claims=exclude_claims,
        )

    def test_everything_works(self) -> None:
        self.do_login()

    def test_mismatch_custom_at_hash_algo(self) -> None:
        if self.skip_invalid_at_hash:
            self.skipTest("the call doesn't match any registered mock.")

        at_hash = OpenIdConnectAuth.calc_at_hash("foobar", "RS256", "sha256")

        if self.allow_invalid_at_hash:
            self.access_token_kwargs = {"at_hash": at_hash}
            self.do_login()
        else:
            self.authtoken_raised("invalid_claim", at_hash=at_hash)

    def test_invalid_custom_at_hash_algo(self) -> None:
        with self.assertRaisesRegex(
            NotImplementedError, "Unsupported custom at hash algorithm"
        ):
            OpenIdConnectAuth.calc_at_hash("foobar", "RS256", "INVALID_ALGO")


class OpenIdConnectWithAcrValues(ExampleOpenIdConnectAuth):
    ACR_VALUES = "urn:mace:incommon:iap:silver"


class ExampleOpenIdConnectAcrValuesTest(OpenIdConnectTest):
    backend_path = (
        "social_core.tests.backends.test_open_id_connect.OpenIdConnectWithAcrValues"
    )
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"
    acr = "urn:mace:incommon:iap:silver"

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps({"preferred_username": self.expected_username}),
            content_type="text/json",
        )

    def get_id_token(self, *args, **kwargs):
        id_token = super().get_id_token(*args, **kwargs)
        id_token["acr"] = self.acr
        return id_token

    def test_everything_works(self) -> None:
        self.do_login()

    def test_acr_values_in_auth_params(self) -> None:
        params = self.backend.auth_params(state=self.backend.get_or_create_state())
        self.assertEqual(params["acr_values"], "urn:mace:incommon:iap:silver")

    def test_any_requested_acr_is_accepted(self) -> None:
        setting = f"SOCIAL_AUTH_{self.name}_ACR_VALUES"
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                setting: "urn:mace:incommon:iap:gold urn:mace:incommon:iap:silver",
            }
        )
        self.do_login()

    def test_missing_acr(self) -> None:
        self.authtoken_raised("invalid_claim", exclude_claims=("acr",))

    def test_unrequested_acr(self) -> None:
        self.acr = "urn:mace:incommon:iap:bronze"
        self.authtoken_raised("invalid_claim")


class OpenIdConnectWithLoginHint(ExampleOpenIdConnectAuth):
    LOGIN_HINT = "user@example.com"


class ExampleOpenIdConnectLoginHintTest(OpenIdConnectTest):
    backend_path = (
        "social_core.tests.backends.test_open_id_connect.OpenIdConnectWithLoginHint"
    )
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps({"preferred_username": self.expected_username}),
            content_type="text/json",
        )

    def test_everything_works(self) -> None:
        self.do_login()

    def test_login_hint_in_auth_params(self) -> None:
        params = self.backend.auth_params(state=self.backend.get_or_create_state())
        self.assertEqual(params["login_hint"], "user@example.com")


class OpenIdConnectWithIdTokenHint(ExampleOpenIdConnectAuth):
    ID_TOKEN_HINT = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.fake"


class ExampleOpenIdConnectIdTokenHintTest(OpenIdConnectTest):
    backend_path = (
        "social_core.tests.backends.test_open_id_connect.OpenIdConnectWithIdTokenHint"
    )
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps({"preferred_username": self.expected_username}),
            content_type="text/json",
        )

    def test_everything_works(self) -> None:
        self.do_login()

    def test_id_token_hint_in_auth_params(self) -> None:
        params = self.backend.auth_params(state=self.backend.get_or_create_state())
        self.assertEqual(
            params["id_token_hint"],
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.fake",
        )


class OpenIdConnectWithUiLocales(ExampleOpenIdConnectAuth):
    UI_LOCALES = "en-US fr-CA"


class ExampleOpenIdConnectUiLocalesTest(OpenIdConnectTest):
    backend_path = (
        "social_core.tests.backends.test_open_id_connect.OpenIdConnectWithUiLocales"
    )
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"

    def pre_complete_callback(self, start_url) -> None:
        super().pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            url=self.backend.userinfo_url(),
            status=200,
            body=json.dumps({"preferred_username": self.expected_username}),
            content_type="text/json",
        )

    def test_everything_works(self) -> None:
        self.do_login()

    def test_ui_locales_in_auth_params(self) -> None:
        params = self.backend.auth_params(state=self.backend.get_or_create_state())
        self.assertEqual(params["ui_locales"], "en-US fr-CA")


class OpenIdConnectWithInvalidParams(ExampleOpenIdConnectAuth):
    """Test invalid empty parameter values"""


class ExampleOpenIdConnectInvalidParamsTest(OpenIdConnectTest):
    backend_path = (
        "social_core.tests.backends.test_open_id_connect.OpenIdConnectWithInvalidParams"
    )
    issuer = "https://example.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/oidc/auth",
            "token_endpoint": "https://example.com/oidc/token",
            "userinfo_endpoint": "https://example.com/oidc/userinfo",
            "revocation_endpoint": "https://example.com/oidc/revoke",
            "jwks_uri": "https://example.com/oidc/certs",
        }
    )

    expected_username = "cartman"

    def test_empty_acr_values_raises_error(self) -> None:
        with self.assertRaises(AuthConfigurationError):
            self.strategy.set_settings(
                {
                    **self.extra_settings(),
                    f"SOCIAL_AUTH_{self.backend.name.upper().replace('-', '_')}_ACR_VALUES": "",
                }
            )
            self.backend.auth_params(state=self.backend.get_or_create_state())

    def test_empty_login_hint_raises_error(self) -> None:
        with self.assertRaises(AuthConfigurationError):
            self.strategy.set_settings(
                {
                    **self.extra_settings(),
                    f"SOCIAL_AUTH_{self.backend.name.upper().replace('-', '_')}_LOGIN_HINT": "",
                }
            )
            self.backend.auth_params(state=self.backend.get_or_create_state())

    def test_empty_id_token_hint_raises_error(self) -> None:
        with self.assertRaises(AuthConfigurationError):
            self.strategy.set_settings(
                {
                    **self.extra_settings(),
                    f"SOCIAL_AUTH_{self.backend.name.upper().replace('-', '_')}_ID_TOKEN_HINT": "",
                }
            )
            self.backend.auth_params(state=self.backend.get_or_create_state())

    def test_empty_ui_locales_raises_error(self) -> None:
        with self.assertRaises(AuthConfigurationError):
            self.strategy.set_settings(
                {
                    **self.extra_settings(),
                    f"SOCIAL_AUTH_{self.backend.name.upper().replace('-', '_')}_UI_LOCALES": "",
                }
            )
            self.backend.auth_params(state=self.backend.get_or_create_state())


class OpenIdConnectSubclassEmailKeyTest(unittest.TestCase):
    backend_paths = (
        "social_core.backends.cas.CASOpenIdConnectAuth",
        "social_core.backends.cesid.CesidOpenIdConnect",
        "social_core.backends.egi_checkin.EGICheckinOpenIdConnect",
        "social_core.backends.einfracz.EInfraCZOpenIdConnect",
        "social_core.backends.globus.GlobusOpenIdConnect",
        "social_core.backends.helmholtz.HelmholtzOpenIdConnect",
        "social_core.backends.lifescience.LifeScienceOpenIdConnect",
        "social_core.backends.nfdi.NFDIOpenIdConnect",
        "social_core.backends.ping.PingOpenIdConnect",
    )

    def test_get_user_details_custom_email_key(self) -> None:
        claims = {"email": "user@self.example", "work_email": "user@corp.example"}
        for backend_path in self.backend_paths:
            with self.subTest(backend=backend_path):
                strategy = TestStrategy(TestStorage)
                strategy.set_settings({"SOCIAL_AUTH_EMAIL_KEY": "work_email"})
                backend = module_member(backend_path)(strategy)

                with patch.object(backend, "user_data", return_value=claims):
                    details = backend.get_user_details(
                        {**claims, "access_token": "token"}
                    )

                self.assertEqual(details["email"], "user@corp.example")

    def test_response_only_subclasses_do_not_fill_missing_profile_fields(self) -> None:
        for backend_path in (
            "social_core.backends.cesid.CesidOpenIdConnect",
            "social_core.backends.einfracz.EInfraCZOpenIdConnect",
            "social_core.backends.globus.GlobusOpenIdConnect",
            "social_core.backends.lifescience.LifeScienceOpenIdConnect",
        ):
            with self.subTest(backend=backend_path):
                backend = module_member(backend_path)(TestStrategy(TestStorage))
                backend.id_token = {
                    "email": "token@example.org",
                    "name": "Token Name",
                    "preferred_username": "token-name",
                }
                details = backend.get_user_details({"sub": "subject"})
                self.assertIsNone(details["email"])
                self.assertIsNone(details["fullname"])
                self.assertIsNone(details["username"])


class OpenIdConnectEmailVerificationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.strategy = TestStrategy(TestStorage)
        self.strategy.set_settings({"SOCIAL_AUTH_WHITELISTED_DOMAINS": ["example.org"]})
        self.backend = OpenIdConnectAuth(self.strategy)

    def allowed(self, response: dict[str, object]) -> bool:
        return self.backend.auth_allowed(
            response, self.backend.get_user_details(response)
        )

    def test_allowlist_accepts_quoted_pair_local_part(self) -> None:
        self.backend.id_token = None
        self.assertTrue(self.allowed({"email": '"foo\\ bar"@example.org'}))

    def test_userinfo_marker_follows_userinfo_email(self) -> None:
        self.backend.id_token = {"email": "member@example.org", "email_verified": True}
        self.assertFalse(
            self.allowed({"email": "member@example.org", "email_verified": False})
        )
        self.assertTrue(
            self.allowed({"email": "member@example.org", "email_verified": True})
        )

    def test_id_token_marker_follows_id_token_email(self) -> None:
        self.backend.id_token = {"email": "member@example.org", "email_verified": False}
        self.assertFalse(self.allowed({"email_verified": True}))
        self.backend.id_token["email_verified"] = True
        self.assertTrue(self.allowed({"email_verified": False}))

    def test_custom_email_uses_only_configured_marker(self) -> None:
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_WHITELISTED_DOMAINS": ["example.org"],
                "SOCIAL_AUTH_EMAIL_KEY": "work_email",
                "SOCIAL_AUTH_EMAIL_VERIFIED_KEY": "work_email_verified",
            }
        )
        self.assertFalse(
            self.allowed(
                {
                    "work_email": "member@example.org",
                    "email_verified": True,
                    "work_email_verified": False,
                }
            )
        )
        self.assertTrue(
            self.allowed(
                {
                    "work_email": "member@example.org",
                    "email_verified": False,
                    "work_email_verified": True,
                }
            )
        )
        self.assertTrue(self.allowed({"work_email": "member@example.org"}))
