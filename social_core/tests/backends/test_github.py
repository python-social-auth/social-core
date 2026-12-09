import base64
import json
from typing import Any, cast
from unittest import TestCase
from unittest.mock import patch

import responses
from responses import matchers

from social_core.exceptions import (
    AuthCanceled,
    AuthConfigurationError,
    AuthCredentialError,
    AuthInputError,
    AuthPolicyError,
    AuthProviderError,
    AuthResponseError,
    AuthSessionError,
)
from social_core.tests.models import TestUserSocialAuth, User
from social_core.utils import get_querystring, parse_qs

from .oauth import BaseAuthUrlTestMixin, OAuth2StateTestMixin, OAuth2Test

CAPTURE_GITHUB_EMAILS_PIPELINE = (
    "social_core.tests.backends.test_github.capture_github_emails"
)


def capture_github_emails(strategy, response, *args, **kwargs) -> None:
    strategy.session_set("github_emails", response.get("emails"))


class TestCaptureGithubEmails(TestCase):
    class DummyStrategy:
        def __init__(self) -> None:
            self.data: dict[str, Any] = {}

        def session_set(self, key, value) -> None:
            self.data[key] = value

    def test_capture_github_emails_missing_emails_key(self) -> None:
        strategy = self.DummyStrategy()

        capture_github_emails(strategy, {})

        assert "github_emails" in strategy.data
        assert strategy.data["github_emails"] is None

    def test_capture_github_emails_response_none_raises_attribute_error(self) -> None:
        strategy = self.DummyStrategy()

        with self.assertRaises(AttributeError):
            capture_github_emails(strategy, None)


class GithubOAuth2Test(OAuth2Test, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.github.GithubOAuth2"
    user_data_url = "https://api.github.com/user"
    expected_username = "foobar"
    access_token_body = json.dumps(
        {
            "access_token": "foobar",
            "token_type": "bearer",
            "expires_in": 28800,
            "refresh_token": "foobar-refresh-token",
        }
    )
    refresh_token_body = json.dumps(
        {
            "access_token": "foobar-new-token",
            "token_type": "bearer",
            "expires_in": 28800,
            "refresh_token": "foobar-new-refresh-token",
            "refresh_token_expires_in": 15897600,
            "scope": "",
        }
    )
    user_data_body = json.dumps(
        {
            "login": "foobar",
            "id": 1,
            "avatar_url": "https://github.com/images/error/foobar_happy.gif",
            "gravatar_id": "somehexcode",
            "url": "https://api.github.com/users/foobar",
            "name": "monalisa foobar",
            "company": "GitHub",
            "blog": "https://github.com/blog",
            "location": "San Francisco",
            "email": "foo@bar.com",
            "hireable": False,
            "bio": "There once was...",
            "public_repos": 2,
            "public_gists": 1,
            "followers": 20,
            "following": 0,
            "html_url": "https://github.com/foobar",
            "created_at": "2008-01-14T04:33:35Z",
            "type": "User",
            "total_private_repos": 100,
            "owned_private_repos": 100,
            "private_gists": 81,
            "disk_usage": 10000,
            "collaborators": 8,
            "plan": {
                "name": "Medium",
                "space": 400,
                "collaborators": 10,
                "private_repos": 20,
            },
        }
    )

    def do_login(self):
        user = super().do_login()
        self.assertTrue(user.social)
        social = user.social[0]

        self.assertIsNotNone(social.extra_data["expires_in"])
        self.assertIsNotNone(social.extra_data["refresh_token"])

        return user

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()

    def test_refresh_token(self) -> None:
        _user, social = self.do_refresh_token()
        self.assertEqual(social.extra_data["access_token"], "foobar-new-token")


class GithubDirectTokenTest(OAuth2Test):
    backend_path = GithubOAuth2Test.backend_path
    user_data_url = GithubOAuth2Test.user_data_url
    user_data_body = GithubOAuth2Test.user_data_body
    access_token_body = GithubOAuth2Test.access_token_body
    token_check_url = "https://api.github.com/applications/a-key/token"

    def test_direct_token_signs_in_linked_user(self) -> None:
        user = User("linked-user")
        TestUserSocialAuth(user, "github", "1", id_key="id")
        credentials = base64.b64encode(b"a-key:a-secret-key").decode()
        responses.add(
            responses.POST,
            self.token_check_url,
            json={"app": {"client_id": "a-key"}},
            match=[
                matchers.header_matcher({"Authorization": f"Basic {credentials}"}),
                matchers.json_params_matcher({"access_token": "foobar"}),
            ],
        )
        responses.add(
            responses.GET,
            self.user_data_url,
            body=self.user_data_body,
            content_type=self.user_data_content_type,
        )

        self.assertIs(self.backend.do_auth("foobar"), user)
        self.assertEqual(
            [call.request.url for call in responses.calls],
            [self.token_check_url, self.user_data_url],
        )

    def test_unverified_client_stops_before_profile_lookup(self) -> None:
        for token_info, error_code in (
            ({"app": {"client_id": "another-client"}}, "invalid_claim"),
            ({"app": {"client_id": ["a-key"]}}, "invalid_claim"),
            ({"app": {}}, "missing_claim"),
            ({"app": "a-key"}, "missing_claim"),
        ):
            with self.subTest(token_info=token_info):
                responses.reset()
                responses.add(responses.POST, self.token_check_url, json=token_info)
                with (
                    patch.object(self.strategy, "authenticate") as authenticate,
                    self.assertRaises(AuthResponseError) as caught,
                ):
                    self.backend.do_auth("foobar", response={"access_token": "foobar"})

                self.assertEqual(caught.exception.code, error_code)
                self.assertEqual(caught.exception.claim, "app.client_id")
                self.assertEqual(caught.exception.stage, "token_validation")
                self.assertEqual(
                    [call.request.url for call in responses.calls],
                    [self.token_check_url],
                )
                authenticate.assert_not_called()

    def test_token_check_http_errors_stop_before_profile_lookup(self) -> None:
        for status in (404, 503):
            with self.subTest(status=status):
                responses.reset()
                responses.add(responses.POST, self.token_check_url, status=status)
                with (
                    patch.object(self.strategy, "authenticate") as authenticate,
                    self.assertRaises(AuthProviderError) as caught,
                ):
                    self.backend.do_auth("foobar")

                self.assertEqual(caught.exception.status_code, status)
                self.assertEqual(caught.exception.stage, "token_validation")
                self.assertEqual(
                    [call.request.url for call in responses.calls],
                    [self.token_check_url],
                )
                authenticate.assert_not_called()

    def test_invalid_direct_token_fails_without_network_request(self) -> None:
        for token in ("", None, 123):
            with self.subTest(token=token), self.assertRaises(AuthInputError) as caught:
                self.backend.do_auth(token)
            self.assertEqual(caught.exception.parameter, "access_token")
            self.assertEqual(caught.exception.stage, "token_validation")
        self.assertEqual(len(responses.calls), 0)

    def test_missing_client_credentials_fail_without_network_request(self) -> None:
        for key in ("KEY", "SECRET"):
            with self.subTest(key=key):
                self.strategy.set_settings({f"SOCIAL_AUTH_GITHUB_{key}": ""})
                with self.assertRaises(AuthConfigurationError) as caught:
                    self.backend.do_auth("foobar")
                self.assertEqual(caught.exception.parameter, key)
                self.assertEqual(caught.exception.stage, "token_validation")
                self.strategy.set_settings(self.extra_settings())
        self.assertEqual(len(responses.calls), 0)

    def test_direct_call_checks_token_after_browser_callback(self) -> None:
        for profile_status in (200, 503):
            with self.subTest(profile_status=profile_status):
                responses.reset()
                start_url = self.backend.start().url
                self.strategy.set_request_data(
                    {"code": "code", "state": get_querystring(start_url)["state"]},
                    self.backend,
                )
                self.pre_complete_callback(start_url)
                responses.add(
                    responses.GET,
                    self.user_data_url,
                    status=profile_status,
                    body=self.user_data_body,
                    content_type=self.user_data_content_type,
                )

                if profile_status == 200:
                    self.assertEqual(self.backend.complete().username, "foobar")
                else:
                    with self.assertRaises(AuthProviderError) as callback_error:
                        self.backend.complete()
                    self.assertEqual(callback_error.exception.stage, "user_info")

                responses.add(responses.POST, self.token_check_url, status=404)
                with self.assertRaises(AuthProviderError) as direct_error:
                    self.backend.do_auth("foobar")
                self.assertEqual(direct_error.exception.stage, "token_validation")
                self.assertEqual(
                    [call.request.url for call in responses.calls],
                    [
                        self.backend.access_token_url(),
                        self.user_data_url,
                        self.token_check_url,
                    ],
                )

    def test_pipeline_cannot_reuse_callback_token_exemption(self) -> None:
        start_url = self.backend.start().url
        self.strategy.set_request_data(
            {"code": "code", "state": get_querystring(start_url)["state"]}, self.backend
        )
        self.pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            self.user_data_url,
            body=self.user_data_body,
            content_type=self.user_data_content_type,
        )
        responses.add(responses.POST, self.token_check_url, status=404)

        def authenticate(*args, **kwargs):
            with self.assertRaises(AuthProviderError) as caught:
                self.backend.do_auth("foobar")
            self.assertEqual(caught.exception.stage, "token_validation")

        with patch.object(
            self.strategy, "authenticate", side_effect=authenticate
        ) as pipeline:
            self.backend.complete()

        pipeline.assert_called_once()
        self.assertEqual(responses.calls[-1].request.url, self.token_check_url)


class GithubAppAuthTest(GithubOAuth2Test, OAuth2StateTestMixin):
    backend_path = "social_core.backends.github.GithubAppAuth"

    @staticmethod
    def installation_callback_data(
        state: str | None = None, code: str = "installation-code"
    ) -> dict[str, str]:
        data = {
            "code": code,
            "installation_id": "12345",
            "setup_action": "install",
        }
        if state is not None:
            data["state"] = state
        return data

    def test_installation_callback_without_state_restarts_oauth(self) -> None:
        self.strategy.set_request_data(self.installation_callback_data(), self.backend)

        redirect = self.backend.complete()

        self.assertTrue(redirect.url.startswith(self.backend.authorization_url()))
        state = get_querystring(redirect.url).get("state")
        self.assertIsNotNone(state)
        transaction = self.strategy.session_get(self.backend.transaction_key(state))
        assert isinstance(transaction, dict)
        self.assertEqual(
            state,
            transaction["state"],
        )
        self.assertEqual(len(responses.calls), 0)

    def test_restarted_oauth_exchanges_only_fresh_code(self) -> None:
        self.strategy.set_request_data(
            self.installation_callback_data(code="untrusted-installation-code"),
            self.backend,
        )
        redirect = self.backend.complete()
        state = get_querystring(redirect.url)["state"]

        self.strategy.set_request_data(
            {"code": "state-bound-code", "state": state}, self.backend
        )
        self.pre_complete_callback(redirect.url)
        responses.add(
            responses.GET,
            self.user_data_url,
            body=self.user_data_body,
            content_type="application/json",
        )

        user = self.backend.complete()

        token_request = next(
            call.request
            for call in responses.calls
            if cast("str", call.request.url).startswith(self.backend.access_token_url())
        )
        self.assertEqual(parse_qs(token_request.body)["code"], "state-bound-code")
        self.assertEqual(user.username, self.expected_username)

    def test_incomplete_installation_callback_rejects_missing_state(self) -> None:
        for missing_name in ("code", "installation_id", "setup_action"):
            with self.subTest(missing_name=missing_name):
                data = self.installation_callback_data()
                data.pop(missing_name)
                self.strategy.request_data().clear()
                self.strategy.set_request_data(data, self.backend)

                with self.assertRaises(AuthInputError):
                    self.backend.complete()

        self.assertEqual(len(responses.calls), 0)

    def test_rejected_refresh_token_requires_reauthentication(self) -> None:
        # GitHub answers an expired or reused refresh token with HTTP 200.
        self.refresh_token_body = json.dumps(
            {
                "error": "bad_refresh_token",
                "error_description": "The refresh token passed is incorrect or expired.",
            }
        )

        with self.assertRaises(AuthCredentialError) as context:
            self.do_refresh_token()
        self.assertEqual(context.exception.code, "reauthentication_required")
        self.assertEqual(context.exception.stage, "refresh")

    def test_installation_callback_preserves_provider_errors(self) -> None:
        data = self.installation_callback_data()
        data["error"] = "access_denied"
        self.strategy.set_request_data(data, self.backend)

        with self.assertRaises(AuthCanceled):
            self.backend.complete()

        self.assertEqual(len(responses.calls), 0)

    def test_installation_callback_rejects_mismatched_state(self) -> None:
        self.backend.start()
        self.strategy.set_request_data(
            self.installation_callback_data("attacker-state"), self.backend
        )

        with self.assertRaises(AuthSessionError):
            self.backend.complete()

        self.assertEqual(len(responses.calls), 0)

    def test_installation_callback_accepts_matching_state(self) -> None:
        start_url = self.backend.start().url
        state = get_querystring(start_url)["state"]
        self.strategy.set_request_data(
            self.installation_callback_data(state), self.backend
        )
        self.pre_complete_callback(start_url)
        responses.add(
            responses.GET,
            self.user_data_url,
            body=self.user_data_body,
            content_type="application/json",
        )

        user = self.backend.complete()

        self.assertEqual(user.username, self.expected_username)


class GithubOAuth2NoEmailTest(GithubOAuth2Test):
    emails_url = "https://api.github.com/user/emails"
    user_data_body = json.dumps(
        {
            "login": "foobar",
            "id": 1,
            "avatar_url": "https://github.com/images/error/foobar_happy.gif",
            "gravatar_id": "somehexcode",
            "url": "https://api.github.com/users/foobar",
            "name": "monalisa foobar",
            "company": "GitHub",
            "blog": "https://github.com/blog",
            "location": "San Francisco",
            "email": "",
            "hireable": False,
            "bio": "There once was...",
            "public_repos": 2,
            "public_gists": 1,
            "followers": 20,
            "following": 0,
            "html_url": "https://github.com/foobar",
            "created_at": "2008-01-14T04:33:35Z",
            "type": "User",
            "total_private_repos": 100,
            "owned_private_repos": 100,
            "private_gists": 81,
            "disk_usage": 10000,
            "collaborators": 8,
            "plan": {
                "name": "Medium",
                "space": 400,
                "collaborators": 10,
                "private_repos": 20,
            },
        }
    )

    def add_emails_response(
        self, emails: list[dict[str, str | bool]], status: int = 200
    ) -> None:
        responses.add(
            responses.GET,
            self.emails_url,
            status=status,
            body=json.dumps(emails),
            content_type="application/json",
        )

    def capture_emails_in_pipeline(self) -> None:
        pipeline = self.strategy.get_pipeline(self.backend)
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_PIPELINE": (
                    pipeline[0],
                    CAPTURE_GITHUB_EMAILS_PIPELINE,
                    *pipeline[1:],
                )
            }
        )

    def test_login_email_denied(self) -> None:
        self.add_emails_response([], status=403)
        self.do_login()

    def test_login_email_denied_with_domain_whitelist(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_GITHUB_WHITELISTED_DOMAINS": ["example.com"]}
        )
        self.add_emails_response([], status=403)

        with self.assertRaises(AuthPolicyError):
            self.do_login()

    def test_login_with_empty_email_list(self) -> None:
        self.add_emails_response([])
        user = self.do_login()
        self.assertNotIn("emails", user.social[0].extra_data)

    def test_login_next_format(self) -> None:
        self.add_emails_response([{"email": "foo@bar.com"}])
        user = self.do_login()
        self.assertEqual(user.email, "foo@bar.com")

    def test_login(self) -> None:
        emails: list[dict[str, str | bool]] = [
            {"email": "secondary@example.com", "primary": False},
            {"email": "foo@bar.com", "primary": True},
        ]
        self.add_emails_response(emails)
        self.capture_emails_in_pipeline()

        user = self.do_login()

        self.assertEqual(self.strategy.session_get("github_emails"), emails)
        self.assertEqual(user.email, "foo@bar.com")
        self.assertNotIn("emails", user.social[0].extra_data)

    def test_partial_pipeline(self) -> None:
        self.add_emails_response([{"email": "foo@bar.com"}])
        self.do_partial_pipeline()

    def test_refresh_token(self) -> None:
        self.add_emails_response([{"email": "foo@bar.com"}])
        self.do_refresh_token()


class GithubOrganizationOAuth2Test(GithubOAuth2Test):
    backend_path = "social_core.backends.github.GithubOrganizationOAuth2"

    def auth_handlers(self, start_url):
        url = "https://api.github.com/orgs/foobar/members/foobar"
        responses.add(responses.GET, url, status=204, body="")
        return super().auth_handlers(start_url)

    def test_login(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_ORG_NAME": "foobar"})
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_ORG_NAME": "foobar"})
        self.do_partial_pipeline()

    def test_refresh_token(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_ORG_NAME": "foobar"})
        self.do_refresh_token()


class GithubOrganizationOAuth2FailTest(GithubOAuth2Test):
    backend_path = "social_core.backends.github.GithubOrganizationOAuth2"

    def auth_handlers(self, start_url):
        url = "https://api.github.com/orgs/foobar/members/foobar"
        responses.add(
            responses.GET,
            url,
            status=404,
            body='{"message": "Not Found"}',
            content_type="application/json",
        )
        return super().auth_handlers(start_url)

    def test_login(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_ORG_NAME": "foobar"})
        with self.assertRaises(AuthPolicyError):
            self.do_login()

    def test_partial_pipeline(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_ORG_NAME": "foobar"})
        with self.assertRaises(AuthPolicyError):
            self.do_partial_pipeline()

    def test_refresh_token(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_ORG_NAME": "foobar"})
        with self.assertRaises(AuthPolicyError):
            self.do_refresh_token()


class GithubTeamOAuth2Test(GithubOAuth2Test):
    backend_path = "social_core.backends.github.GithubTeamOAuth2"

    def auth_handlers(self, start_url):
        url = "https://api.github.com/teams/123/members/foobar"
        responses.add(responses.GET, url, status=204, body="")
        return super().auth_handlers(start_url)

    def test_login(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_TEAM_ID": "123"})
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_TEAM_ID": "123"})
        self.do_partial_pipeline()

    def test_refresh_token(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_TEAM_ID": "123"})
        self.do_refresh_token()


class GithubTeamOAuth2FailTest(GithubOAuth2Test):
    backend_path = "social_core.backends.github.GithubTeamOAuth2"

    def auth_handlers(self, start_url):
        url = "https://api.github.com/teams/123/members/foobar"
        responses.add(
            responses.GET,
            url,
            status=404,
            body='{"message": "Not Found"}',
            content_type="application/json",
        )
        return super().auth_handlers(start_url)

    def test_login(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_TEAM_ID": "123"})
        with self.assertRaises(AuthPolicyError):
            self.do_login()

    def test_partial_pipeline(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_TEAM_ID": "123"})
        with self.assertRaises(AuthPolicyError):
            self.do_partial_pipeline()

    def test_refresh_token(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_GITHUB_TEAM_ID": "123"})
        with self.assertRaises(AuthPolicyError):
            self.do_refresh_token()
