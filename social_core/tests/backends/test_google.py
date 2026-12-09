from __future__ import annotations

import json
import time
from typing import cast
from unittest import mock
from urllib.parse import urlencode

import jwt
import responses

from social_core.actions import do_disconnect
from social_core.exceptions import (
    AuthConfigurationError,
    AuthCredentialError,
    AuthResponseError,
    AuthSessionError,
)
from social_core.tests.models import TestUserSocialAuth, User
from social_core.utils import get_querystring, parse_qs

from .base import BaseBackendTest
from .oauth import (
    BaseAuthUrlTestMixin,
    OAuth1AuthUrlTestMixin,
    OAuth1Test,
    OAuth2StateTestMixin,
    OAuth2Test,
)
from .open_id_connect import STORED_ID_TOKEN_CONTEXT_KEY, OpenIdConnectTest


class GoogleEmailVerificationTestMixin:
    def _assert_unverified_email_rejected(
        self, claims: dict[str, object], code: str
    ) -> None:
        case = cast("OAuth2Test", self)
        assert case.user_data_body is not None
        response = json.loads(case.user_data_body)
        del response["email_verified"]
        response.update(claims)
        case.user_data_body = json.dumps(response)

        with case.assertRaises(AuthResponseError) as caught:
            case.do_login()

        case.assertEqual(caught.exception.code, code)
        case.assertEqual(caught.exception.claim, "email_verified")
        case.assertEqual(caught.exception.stage, "user_info")
        case.assertEqual(User.cache, {})
        case.assertEqual(TestUserSocialAuth.cache, {})
        case.assertEqual(TestUserSocialAuth.cache_by_uid, {})

    def test_unverified_email(self) -> None:
        self._assert_unverified_email_rejected(
            {"email_verified": False}, "invalid_claim"
        )

    def test_missing_email_verified(self) -> None:
        self._assert_unverified_email_rejected({}, "missing_claim")

    def test_null_email_verified(self) -> None:
        self._assert_unverified_email_rejected(
            {"email_verified": None}, "missing_claim"
        )

    def test_string_email_verified(self) -> None:
        self._assert_unverified_email_rejected(
            {"email_verified": "true"}, "invalid_claim"
        )

    def test_integer_email_verified(self) -> None:
        self._assert_unverified_email_rejected({"email_verified": 1}, "invalid_claim")


class GoogleOAuth2Test(
    GoogleEmailVerificationTestMixin,
    OAuth2Test,
    OAuth2StateTestMixin,
    BaseAuthUrlTestMixin,
):
    backend_path = "social_core.backends.google.GoogleOAuth2"

    user_data_url = "https://www.googleapis.com/oauth2/v3/userinfo"
    token_info_url = "https://oauth2.googleapis.com/tokeninfo"
    expected_username = "foo"
    access_token_body = json.dumps({"access_token": "foobar", "token_type": "bearer"})
    user_data_body = json.dumps(
        {
            "profile": "https://plus.google.com/101010101010101010101",
            "family_name": "Bar",
            "sub": "101010101010101010101",
            "picture": "https://lh5.googleusercontent.com/-ui-GqpNh5Ms/"
            "AAAAAAAAAAI/AAAAAAAAAZw/a7puhHMO_fg/photo.jpg",
            "locale": "en",
            "email_verified": True,
            "given_name": "Foo",
            "email": "foo@bar.com",
            "name": "Foo Bar",
        }
    )

    def test_completed_callback_cannot_reach_token_exchange_again(self) -> None:
        self.do_start()
        calls = len(responses.calls)
        with self.assertRaises(AuthSessionError):
            self.backend.complete()
        self.assertEqual(len(responses.calls), calls)

    def test_two_tabs_complete_in_reverse_order_before_token_exchange_replay(
        self,
    ) -> None:
        start_urls = [self.backend.start().url for _ in range(2)]
        states = [get_querystring(url)["state"] for url in start_urls]
        self.assertNotEqual(*states)
        self.pre_complete_callback(start_urls[0])
        responses.add(
            responses.GET,
            self.user_data_url,
            body=self.user_data_body,
            content_type=self.user_data_content_type,
        )

        for state in reversed(states):
            self.strategy.set_request_data(
                {"code": "foobar", "state": state}, self.backend
            )
            user = self.backend.complete()
            self.assertEqual(user.username, self.expected_username)
            self.assertIsNone(
                self.strategy.session_get(self.backend.transaction_key(state))
            )

        token_url = self.backend.access_token_url()
        token_requests = [
            call for call in responses.calls if call.request.url == token_url
        ]
        self.assertEqual(len(token_requests), 2)
        with self.assertRaises(AuthSessionError):
            self.backend.complete()
        self.assertEqual(
            len([call for call in responses.calls if call.request.url == token_url]),
            2,
        )

    def test_login(self) -> None:
        self.do_login()
        last_request = responses.calls[-1].request
        self.assertEqual(last_request.method, "GET")
        self.assertEqual(self.user_data_url, last_request.url)
        self.assertEqual(last_request.headers["Authorization"], "Bearer foobar")

    def _complete_with_rejected_request(self, token_status: int, user_status: int):
        self.access_token_status = token_status
        rejection = {
            "error": "invalid_request",
            "error_description": "Invalid Credentials",
        }
        if token_status != 200:
            self.access_token_body = json.dumps(rejection)
        start_url = self.backend.start().url
        self.pre_complete_callback(start_url)
        responses.add(
            responses.GET, self.user_data_url, status=user_status, json=rejection
        )
        self.strategy.set_request_data(
            {"code": "foobar", "state": get_querystring(start_url)["state"]},
            self.backend,
        )
        self.backend.complete()

    def test_access_token_rejected_by_userinfo_is_a_credential_error(self) -> None:
        with self.assertRaises(AuthCredentialError) as caught:
            self._complete_with_rejected_request(token_status=200, user_status=401)
        self.assertEqual(caught.exception.code, "credential_rejected")
        self.assertEqual(caught.exception.stage, "user_info")
        self.assertEqual(caught.exception.status_code, 401)
        self.assertEqual(caught.exception.provider_code, "invalid_request")

    def test_invalid_request_at_token_exchange_stays_a_configuration_error(
        self,
    ) -> None:
        with self.assertRaises(AuthConfigurationError) as caught:
            self._complete_with_rejected_request(token_status=400, user_status=401)
        self.assertEqual(caught.exception.stage, "token_exchange")

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()

    def test_with_unique_user_id(self) -> None:
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_GOOGLE_OAUTH2_USE_UNIQUE_USER_ID": True,
            }
        )
        self.do_login()

    def _add_supplied_token_responses(self, token_info: dict[str, object]) -> None:
        responses.add(responses.GET, self.token_info_url, json=token_info)
        responses.add(
            responses.GET,
            self.user_data_url,
            body=self.user_data_body,
            content_type=self.user_data_content_type,
        )

    def _assert_supplied_token_rejected(
        self, token_info: dict[str, object], code: str
    ) -> None:
        self._add_supplied_token_responses(token_info)

        with self.assertRaises(AuthResponseError) as caught:
            self.backend.do_auth("foobar")

        self.assertEqual(caught.exception.code, code)
        self.assertEqual(caught.exception.claim, "aud")
        self.assertEqual(caught.exception.stage, "token_validation")
        self.assertEqual(
            [call.request.url for call in responses.calls],
            [f"{self.token_info_url}?access_token=foobar"],
        )
        self.assertEqual(User.cache, {})
        self.assertEqual(TestUserSocialAuth.cache, {})

    def test_login_does_not_request_token_info(self) -> None:
        self.do_login()
        self.assertFalse(
            [
                call
                for call in responses.calls
                if cast("str", call.request.url).startswith(self.token_info_url)
            ]
        )

    def test_supplied_access_token_for_configured_client(self) -> None:
        self._add_supplied_token_responses({"aud": "a-key", "azp": "a-key"})

        user = self.backend.do_auth("foobar")

        self.assertEqual(user.username, self.expected_username)
        self.assertEqual(
            [call.request.url for call in responses.calls],
            [f"{self.token_info_url}?access_token=foobar", self.user_data_url],
        )

    def test_supplied_access_token_for_configured_audience(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_GOOGLE_OAUTH2_AUDIENCE": ["a-key", "a-mobile-key"]}
        )
        self._add_supplied_token_responses({"aud": "a-mobile-key"})

        user = self.backend.do_auth("foobar")

        self.assertEqual(user.username, self.expected_username)

    def test_supplied_access_token_for_another_client(self) -> None:
        self._assert_supplied_token_rejected({"aud": "another-key"}, "invalid_claim")

    def test_supplied_response_cannot_bypass_audience_check(self) -> None:
        self._add_supplied_token_responses({"aud": "another-key"})
        with self.assertRaises(AuthResponseError) as caught:
            self.backend.do_auth("foobar", response={"access_token": "foobar"})
        self.assertEqual(caught.exception.code, "invalid_claim")
        self.assertEqual(
            [call.request.url for call in responses.calls],
            [f"{self.token_info_url}?access_token=foobar"],
        )

    def test_supplied_access_token_outside_configured_audience(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_GOOGLE_OAUTH2_AUDIENCE": "a-mobile-key"}
        )
        self._assert_supplied_token_rejected({"aud": "a-key"}, "invalid_claim")

    def test_supplied_access_token_without_audience(self) -> None:
        self._assert_supplied_token_rejected({"sub": "1"}, "missing_claim")

    def test_supplied_access_token_with_malformed_audience(self) -> None:
        self._assert_supplied_token_rejected({"aud": ["a-key"]}, "invalid_claim")

    def test_invalid_audience_setting_rejects_before_provider_request(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GOOGLE_OAUTH2_AUDIENCE": []})
        with self.assertRaises(AuthConfigurationError) as caught:
            self.backend.do_auth("foobar")
        self.assertEqual(caught.exception.parameter, "AUDIENCE")
        self.assertEqual(len(responses.calls), 0)

    def test_exchanged_token_exemption_is_consumed_once(self) -> None:
        # Exercise the one-use provenance marker directly.
        # pylint: disable=protected-access
        self._add_supplied_token_responses({"aud": "another-key"})
        self.backend._code_exchange_active = True  # ruff: ignore[private-member-access]
        self.backend._exchanged_access_token = "foobar"  # ruff: ignore[private-member-access]
        self.assertEqual(
            self.backend.do_auth("foobar").username, self.expected_username
        )
        with self.assertRaises(AuthResponseError) as caught:
            self.backend.do_auth("foobar")
        self.assertEqual(caught.exception.claim, "aud")


class GoogleOAuth1Test(OAuth1Test, OAuth1AuthUrlTestMixin):
    backend_path = "social_core.backends.google.GoogleOAuth"
    user_data_url = "https://www.googleapis.com/userinfo/email"
    expected_username = "foobar"
    access_token_body = urlencode(
        {"oauth_token": "foobar", "oauth_token_secret": "foobar-secret"}
    )
    request_token_body = urlencode(
        {
            "oauth_token_secret": "foobar-secret",
            "oauth_token": "foobar",
            "oauth_callback_confirmed": "true",
        }
    )
    user_data_body = urlencode(
        {
            "email": "foobar@gmail.com",
            "isVerified": "true",
            "id": "101010101010101010101",
        }
    )

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()

    def test_with_unique_user_id(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_GOOGLE_OAUTH_USE_UNIQUE_USER_ID": True}
        )
        self.do_login()

    def test_with_anonymous_key_and_secret(self) -> None:
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_GOOGLE_OAUTH_KEY": None,
                "SOCIAL_AUTH_GOOGLE_OAUTH_SECRET": None,
            }
        )
        self.do_login()


class GoogleRevokeTokenTest(GoogleOAuth2Test):
    def test_revoke_token(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_GOOGLE_OAUTH2_REVOKE_TOKENS_ON_DISCONNECT": True}
        )
        self.do_login()
        user = cast("User", User.get(self.expected_username))
        user.password = "password"
        responses.add(
            self._method(self.backend.REVOKE_TOKEN_METHOD),
            self.backend.REVOKE_TOKEN_URL,
            status=200,
        )
        do_disconnect(self.backend, user)


class GoogleOpenIdConnectTest(GoogleEmailVerificationTestMixin, OpenIdConnectTest):
    backend_path = "social_core.backends.google_openidconnect.GoogleOpenIdConnect"
    user_data_url = "https://openidconnect.googleapis.com/v1/userinfo"
    expected_username = "foo"
    user_data_body = json.dumps(
        {"sub": "1234", "email": "foo@bar.com", "email_verified": True}
    )
    issuer = "accounts.google.com"
    openid_config_body = json.dumps(
        {
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_endpoint": "https://www.googleapis.com/oauth2/v4/token",
            "userinfo_endpoint": "https://www.googleapis.com/oauth2/v3/userinfo",
            "revocation_endpoint": "https://accounts.google.com/o/oauth2/revoke",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
            "response_types_supported": [
                "code",
                "token",
                "id_token",
                "code token",
                "code id_token",
                "token id_token",
                "code token id_token",
                "none",
            ],
            "subject_types_supported": [
                "public",
            ],
            "id_token_signing_alg_values_supported": [
                "RS256",
            ],
            "scopes_supported": [
                "openid",
                "email",
                "profile",
            ],
            "token_endpoint_auth_methods_supported": [
                "client_secret_post",
                "client_secret_basic",
            ],
            "claims_supported": [
                "aud",
                "email",
                "email_verified",
                "exp",
                "family_name",
                "given_name",
                "iat",
                "iss",
                "locale",
                "name",
                "picture",
                "sub",
            ],
        }
    )

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()

    def test_refresh_preserves_oidc_data_with_google_extra_data(self) -> None:
        responses.add(
            responses.GET,
            url="https://openidconnect.googleapis.com/v1/userinfo",
            status=200,
            body=json.dumps(
                {
                    "sub": "1234",
                    "email": "foo@bar.com",
                    "email_verified": True,
                    "preferred_username": "foo",
                }
            ),
            content_type="application/json",
        )
        self.access_token_kwargs = {"refresh_token": "refresh-token"}
        self.expected_username = "foo"
        social = self.do_login().social[0]
        self.assertIn("id_token", social.extra_data)
        original_context = social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY]
        self.assertEqual(original_context["sub"], "1234")

        self.refresh_social(social, self.refresh_response())

        self.assertEqual(social.extra_data["access_token"], "refreshed-access-token")
        self.assertEqual(
            social.extra_data[STORED_ID_TOKEN_CONTEXT_KEY],
            original_context,
        )

    def test_pkce_can_be_enabled_by_setting(self) -> None:
        self.strategy.set_settings(
            {
                **self.extra_settings(),
                f"SOCIAL_AUTH_{self.name}_USE_PKCE": True,
            }
        )
        responses.add(
            responses.GET,
            url="https://openidconnect.googleapis.com/v1/userinfo",
            status=200,
            body=json.dumps(
                {"preferred_username": "foo@bar.com", "email_verified": True}
            ),
            content_type="text/json",
        )

        self.do_start()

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


class GoogleOneTapTest(BaseBackendTest):
    backend_path = "social_core.backends.google_onetap.GoogleOneTap"
    private_key = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAyF/O/3dZ8p+bYELDbZUwHtrL6FR01TChAffgVr4HXyKWGb25
GpScipmdxCZwzMdIx8sDkQJMY8AeXMAVNT/u6a5HvZshyYqR+IyoEAXIIA9f2v+M
hQrePsXQZ+mwdj+gt2CpIoP7FImyYWmkwNSVcXAEC04ttywEOprsW2jbrVu5L4jM
EeL5EEMCxKHhpqVMF98MOXfALIiPqKmJYJNC1La6/wgSeNbIrgFxj3CulCu0AnOs
Xr+DOwJvdEcCi8VzKWCC2Djbw3HQofE3USGWRC0m18vRp3Y3VNJ6rZu2m0Pi/6nC
Zs7hAQCpQbbZpmFrot7jVoQI4y9R3+x91pTWoQIDAQABAoIBAA49Kgy4aAbC9dEm
Mr9fnymfexGu/Wsa8g4dlcPEQZTZSdkEGkUmc2YGsDyR+L5smPeYWHqzsvGnDjah
cGsLeIhYRKvXfClXdLO4wcaltTN7XuCaprCGSwXN8SyOjDt9nlz5pvtCGBO9DJU5
4yXQKtstTnRD4XbHT3j0rRV6gvCI2DO2ykJtHizcOyeTS7WU7Iwt55kGHog8HpjN
9ujrjkCCsQAgEnaFvwisY21E6VE28LijH+mGpiDtpTkRSFboeBehqz5bfXaFusc2
LPLQOmXtJKBpGrSz31dDKeqzeO65EpCaYOY+SV6mCflE2N6dCecW5yYbpGCMiF6g
c7M1M/kCgYEA/fMOotHXTHqjjSNETdqZqii1iSGFJt/K1jxx6PSqWOPpdAY5qEBP
yV4SRhi/A6Aq15HBRABAjZI1eR2bVpFQXXAZ2O1y/oZZnTgYm67qsMiCkv8qZqqm
g08VZbM73gSzQp6Kn7M5pFJhYUc45ewErJLssihZQ0P2P/g/EpQSLu0CgYEAyf4B
W+RrQCZqn8+3YY/kj49KI6l8DhSSnpfEiYPSwHjVxPPkSaouwn5QZ43yFjWKL7t9
ontAI8rgI11lFA0/vMTlk7LwYivjRs/FO1G/lWmD3gPLyJLkDsTWlj7DESZTuSko
Nuezo0toeGYAwvj8efDaemq1afNZTfo2OA54HAUCgYAbWlnCOd3509/X7OuHgzs3
88iR67Ve2Y4Mg1g1olzS1EGqCJ2fPMYbR3GqcTHp3w+eRonNnEVXul7eG81GhsJk
PhXaosDXH3t5jrg/1Jhc0EwYLznO8ySaUiNY3/Rb1p/EVjVSPEjCJUlt4/EB+ukJ
+Y1bJzNuJlzYyRFqG97VhQKBgQCg7FBA2XXoobKIp3+9plm9VbcHOluvDAzTdK4L
sI4S8TG9u2DAn2ipYuDD335i2zzAUmsBK5gp69Mt2ZZRp0yEI4mTZhfE3povLBBB
9hrf+jQoiHWt0fkHGyKqiE34N8Sz22pCc83V5pnQcdNhgeQDcjNdG+5z/n/Dc/gG
KODf0QKBgGd83wO3vOrxxXaYc0HocqQBXUoD8tveMmlHfE7B5/a3GrW7lbrZZGK9
2HoqEwQAXnz6n1j4pXFh+9PvnU3059Qj/89oAcJhPpro9067R6Og6kETn03YE67S
Ef9c7COsUJeZOpsWXofUG1Lm8iHgRiE9aXyyrltEmcOGdJLy8kIX
-----END RSA PRIVATE KEY-----"""
    public_key = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyF/O/3dZ8p+bYELDbZUw
HtrL6FR01TChAffgVr4HXyKWGb25GpScipmdxCZwzMdIx8sDkQJMY8AeXMAVNT/u
6a5HvZshyYqR+IyoEAXIIA9f2v+MhQrePsXQZ+mwdj+gt2CpIoP7FImyYWmkwNSV
cXAEC04ttywEOprsW2jbrVu5L4jMEeL5EEMCxKHhpqVMF98MOXfALIiPqKmJYJNC
1La6/wgSeNbIrgFxj3CulCu0AnOsXr+DOwJvdEcCi8VzKWCC2Djbw3HQofE3USGW
RC0m18vRp3Y3VNJ6rZu2m0Pi/6nCZs7hAQCpQbbZpmFrot7jVoQI4y9R3+x91pTW
oQIDAQAB
-----END PUBLIC KEY-----"""
    client_id = "a-key"

    def setUp(self) -> None:
        super().setUp()
        responses.add(
            responses.GET,
            "https://www.googleapis.com/oauth2/v1/certs",
            status=200,
            body=json.dumps({"test_key": self.public_key}),
        )

    def _get_jwt_payload(self):
        claimed_at = int(time.time())
        return {
            "sub": "google-user-id",
            "given_name": "test name",
            "email": "test@test.com",
            "email_verified": True,
            "aud": self.client_id,
            "iat": claimed_at,
            "exp": claimed_at + 30,
            "iss": "accounts.google.com",
        }

    def test_auth_url(self) -> None:
        with self.assertRaises(AuthConfigurationError):
            self.backend.start()

    def test_verify_csrf_no_csrf_token_body(self) -> None:
        with self.assertRaises(AuthResponseError):
            self.backend.verify_csrf(request=mock.Mock())

    def test_verify_csrf_no_csrf_token_cookie_not_ignored(self) -> None:
        self.backend.data = {"g_csrf_token": "csrf"}
        with self.assertRaises(AuthSessionError) as caught:
            self.backend.verify_csrf(request=mock.Mock(COOKIES={}))
        self.assertEqual(caught.exception.code, "session_context_missing")
        self.assertEqual(caught.exception.source, "session")
        self.assertEqual(caught.exception.stage, "callback")
        self.assertEqual(caught.exception.recovery, "restart_login")

    def test_verify_csrf_mismatch_requires_session_restart(self) -> None:
        self.backend.data = {"g_csrf_token": "csrf"}
        for ignore_missing in (False, True):
            self.strategy.set_settings(
                {"SOCIAL_AUTH_GOOGLE_ONETAP_IGNORE_MISSING_CSRF_COOKIE": ignore_missing}
            )
            with (
                self.subTest(ignore_missing=ignore_missing),
                self.assertRaises(AuthSessionError) as caught,
            ):
                self.backend.verify_csrf(
                    request=mock.Mock(COOKIES={"g_csrf_token": "other"})
                )
            self.assertEqual(caught.exception.code, "state_mismatch")
            self.assertEqual(caught.exception.source, "session")
            self.assertEqual(caught.exception.stage, "callback")
            self.assertEqual(caught.exception.recovery, "restart_login")

    def test_verify_csrf_no_csrf_token_cookie_ignored(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_GOOGLE_ONETAP_IGNORE_MISSING_CSRF_COOKIE": True}
        )
        self.backend.data = {"g_csrf_token": "csrf"}
        self.backend.verify_csrf(request=mock.Mock(COOKIES={}))

    def test_verify_csrf_valid(self) -> None:
        self.backend.data = {"g_csrf_token": "csrf"}
        self.backend.verify_csrf(request=mock.Mock(COOKIES={"g_csrf_token": "csrf"}))

    def test_verify_csrf_rejects_malformed_tokens(self) -> None:
        for body, cookie in (
            ("é", "csrf"),
            ("csrf", "é"),
            (["csrf"], ["csrf"]),
            ({"csrf": "token"}, {"csrf": "token"}),
            (True, True),
            (123, 123),
            (b"csrf", b"csrf"),
            ("csrf", ["csrf"]),
            (["csrf"], "csrf"),
        ):
            self.backend.data = {"g_csrf_token": body}
            with (
                self.subTest(body=body, cookie=cookie),
                self.assertRaises(AuthSessionError) as caught,
            ):
                self.backend.verify_csrf(
                    request=mock.Mock(COOKIES={"g_csrf_token": cookie})
                )
            self.assertEqual(caught.exception.code, "state_mismatch")
            self.assertEqual(caught.exception.stage, "callback")

    def test_get_decoded_info_error(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GOOGLE_ONETAP_KEY": self.client_id})
        valid_payload = self._get_jwt_payload()
        for name, payload in (
            ("expired", {**valid_payload, "exp": valid_payload["exp"] - 31}),
            ("wrong_audience", {**valid_payload, "aud": "other-client"}),
            ("invalid_signature", valid_payload),
        ):
            credential = jwt.encode(
                payload,
                self.private_key,
                algorithm="RS256",
                headers={"kid": "test_key"},
            )
            if name == "invalid_signature":
                header, body, signature = credential.split(".")
                replacement = "A" if signature[0] != "A" else "B"
                credential = f"{header}.{body}.{replacement}{signature[1:]}"
            self.backend.data = {"credential": credential, "g_csrf_token": "csrf"}
            request = mock.Mock(COOKIES={"g_csrf_token": "csrf"})
            with (
                self.subTest(name=name),
                mock.patch.object(self.strategy, "authenticate") as authenticate,
                self.assertRaises(AuthResponseError) as caught,
            ):
                self.backend.auth_complete(request=request)
            self.assertEqual(caught.exception.code, "invalid_claim")
            self.assertEqual(caught.exception.stage, "token_validation")
            self.assertIsInstance(caught.exception.__cause__, ValueError)
            authenticate.assert_not_called()

    def test_get_decoded_info_success(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GOOGLE_ONETAP_KEY": self.client_id})
        self.backend.data = {
            "credential": jwt.encode(
                self._get_jwt_payload(),
                self.private_key,
                algorithm="RS256",
                headers={"kid": "test_key"},
            ),
            "g_csrf_token": "csrf",
        }
        request = mock.Mock(COOKIES={"g_csrf_token": "csrf"})

        user = self.backend.auth_complete(request=request)

        self.assertEqual(user.email, "test@test.com")
        self.assertEqual(user.first_name, "test name")

    def test_get_decoded_info_requires_client_id(self) -> None:
        for name, settings in (
            ("unset", {}),
            ("none", {"SOCIAL_AUTH_GOOGLE_ONETAP_KEY": None}),
            ("empty", {"SOCIAL_AUTH_GOOGLE_ONETAP_KEY": ""}),
        ):
            self.strategy.set_settings(settings)
            self.backend.data = {
                "credential": jwt.encode(
                    {**self._get_jwt_payload(), "aud": "other-client"},
                    self.private_key,
                    algorithm="RS256",
                    headers={"kid": "test_key"},
                ),
                "g_csrf_token": "csrf",
            }
            request = mock.Mock(COOKIES={"g_csrf_token": "csrf"})
            with (
                self.subTest(name=name),
                mock.patch.object(self.strategy, "authenticate") as authenticate,
                self.assertRaises(AuthConfigurationError) as caught,
            ):
                self.backend.auth_complete(request=request)
            self.assertEqual(caught.exception.code, "missing_setting")
            self.assertEqual(caught.exception.stage, "token_validation")
            self.assertEqual(
                caught.exception.parameter, "SOCIAL_AUTH_GOOGLE_ONETAP_KEY"
            )
            authenticate.assert_not_called()

    def test_rejects_unverified_email_before_authentication(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GOOGLE_ONETAP_KEY": self.client_id})
        for claims, code in (
            ({}, "missing_claim"),
            ({"email_verified": None}, "missing_claim"),
            ({"email_verified": False}, "invalid_claim"),
            ({"email_verified": "true"}, "invalid_claim"),
            ({"email_verified": 1}, "invalid_claim"),
        ):
            payload = self._get_jwt_payload()
            del payload["email_verified"]
            payload.update(claims)
            self.backend.data = {
                "credential": jwt.encode(
                    payload,
                    self.private_key,
                    algorithm="RS256",
                    headers={"kid": "test_key"},
                ),
                "g_csrf_token": "csrf",
            }
            request = mock.Mock(COOKIES={"g_csrf_token": "csrf"})
            with (
                self.subTest(claims=claims),
                mock.patch.object(self.strategy, "authenticate") as authenticate,
                self.assertRaises(AuthResponseError) as caught,
            ):
                self.backend.auth_complete(request=request)

            self.assertEqual(caught.exception.code, code)
            self.assertEqual(caught.exception.claim, "email_verified")
            self.assertEqual(caught.exception.stage, "token_validation")
            authenticate.assert_not_called()
            self.assertEqual(User.cache, {})
            self.assertEqual(TestUserSocialAuth.cache, {})
            self.assertEqual(TestUserSocialAuth.cache_by_uid, {})
