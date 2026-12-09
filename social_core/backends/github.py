"""
Github OAuth2 backend, docs at:
    https://python-social-auth.readthedocs.io/en/latest/backends/github.html
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urljoin

from social_core.backends.base import ResponseT_co
from social_core.exceptions import (
    AuthConfigurationError,
    AuthInputError,
    AuthPolicyError,
    AuthProviderError,
    AuthResponseError,
    SocialAuthBaseException,
)
from social_core.utils import constant_time_compare

from .oauth import BaseOAuth2

if TYPE_CHECKING:
    from social_core.storage import UserProtocol


_exchanged_token: ContextVar[tuple[object, str] | None] = ContextVar(
    "github_exchanged_token", default=None
)


class GithubOAuth2(BaseOAuth2[ResponseT_co]):
    """Github OAuth authentication backend"""

    name = "github"
    title = "GitHub"
    icon = "github.svg"
    API_URL = "https://api.github.com/"
    AUTHORIZATION_URL = "https://github.com/login/oauth/authorize"
    ACCESS_TOKEN_URL = "https://github.com/login/oauth/access_token"
    SCOPE_SEPARATOR = ","
    REDIRECT_STATE = False
    STATE_PARAMETER = True
    EXTRA_DATA = [
        ("id", "id"),
        ("expires_in", "expires_in"),
        ("login", "login"),
        ("refresh_token", "refresh_token"),
    ]

    def api_url(self) -> str:
        return self.API_URL

    def _do_auth_with_exchanged_token(
        self, access_token: str, *args: Any, response: dict[str, Any], **kwargs: Any
    ) -> UserProtocol | ResponseT_co | None:
        # Scope the exchange to this callback independently of caller-supplied data.
        marker = _exchanged_token.set((self, access_token))
        try:
            return super()._do_auth_with_exchanged_token(
                access_token, *args, response=response, **kwargs
            )
        finally:
            _exchanged_token.reset(marker)

    def do_auth(
        self, access_token: str, *args: Any, **kwargs: Any
    ) -> UserProtocol | ResponseT_co | None:
        if not isinstance(access_token, str) or not access_token:
            raise AuthInputError(
                self, parameter="access_token", stage="token_validation"
            )

        exchanged = _exchanged_token.get()
        if (
            exchanged is not None
            and exchanged[0] is self
            and constant_time_compare(exchanged[1], access_token)
        ):
            _exchanged_token.set(None)
        else:
            self._validate_token_audience(access_token)
        return super().do_auth(access_token, *args, **kwargs)

    def _validate_token_audience(self, access_token: str) -> None:
        client_id, client_secret = self.get_key_and_secret()
        for setting, value in (("KEY", client_id), ("SECRET", client_secret)):
            if not isinstance(value, str) or not value:
                raise AuthConfigurationError(
                    self,
                    code="missing_setting" if not value else "invalid_setting",
                    parameter=setting,
                    stage="token_validation",
                )

        token_info = self.get_json(
            urljoin(self.api_url(), f"applications/{quote(client_id, safe='')}/token"),
            method="POST",
            auth=(client_id, client_secret),
            headers={"Accept": "application/vnd.github+json"},
            json={"access_token": access_token},
            stage="token_validation",
        )
        app = token_info.get("app") if isinstance(token_info, dict) else None
        audience = app.get("client_id") if isinstance(app, dict) else None
        if not isinstance(audience, str) or audience != client_id:
            raise AuthResponseError(
                self,
                code="missing_claim" if audience is None else "invalid_claim",
                claim="app.client_id",
                stage="token_validation",
            )

    def get_user_details(self, response):
        """Return user details from Github account"""
        fullname = response.get("name")
        first_name = None
        last_name = None
        return {
            "username": response.get("login"),
            "email": response.get("email") or "",
            "fullname": fullname,
            "first_name": first_name,
            "last_name": last_name,
        }

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Loads user data from service"""
        data = self._user_data(access_token)
        if not data.get("email") or "user:email" in self.get_scope():
            try:
                emails = self._user_data(access_token, "/emails")
            except (AuthProviderError, AuthResponseError):
                emails = []
            except SocialAuthBaseException:
                raise
            except (ValueError, TypeError):
                emails = []
            else:
                data["emails"] = emails

            if emails:
                email = emails[0]
                primary_emails = [
                    e for e in emails if not isinstance(e, dict) or e.get("primary")
                ]
                if primary_emails:
                    email = primary_emails[0]
                data["email"] = email["email"]
        return data

    def _user_data(self, access_token, path=None):
        url = urljoin(self.api_url(), f"user{path or ''}")
        return self.get_json(url, headers={"Authorization": f"token {access_token}"})


class GithubMemberOAuth2(GithubOAuth2[ResponseT_co]):
    no_member_string = ""

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Loads user data from service"""
        user_data = super().user_data(access_token, *args, **kwargs)
        headers = {"Authorization": f"token {access_token}"}
        try:
            self.request(self.member_url(user_data), headers=headers)
        except AuthProviderError as err:
            # if the user is a member of the organization, response code
            # will be 204, see http://bit.ly/ZS6vFl
            if err.status_code == 404:
                raise AuthPolicyError(
                    self,
                    "User doesn't belong to the organization",
                    code="membership_required",
                    stage="user_info",
                ) from err
            raise
        return user_data

    def member_url(self, user_data):
        raise NotImplementedError("Implement in subclass")


class GithubOrganizationOAuth2(GithubMemberOAuth2[ResponseT_co]):
    """Github OAuth2 authentication backend for organizations"""

    name = "github-org"
    title = "GitHub Organization"
    icon = "github.svg"
    no_member_string = "User doesn't belong to the organization"

    def member_url(self, user_data):
        return urljoin(
            self.api_url(),
            f"orgs/{self.setting('NAME')}/members/{user_data.get('login')}",
        )


class GithubTeamOAuth2(GithubMemberOAuth2[ResponseT_co]):
    """Github OAuth2 authentication backend for teams"""

    name = "github-team"
    title = "GitHub Team"
    icon = "github.svg"
    no_member_string = "User doesn't belong to the team"

    def member_url(self, user_data):
        return urljoin(
            self.api_url(),
            f"teams/{self.setting('ID')}/members/{user_data.get('login')}",
        )


class GithubAppAuth(GithubOAuth2[ResponseT_co]):
    """GitHub App OAuth authentication backend.

    App installation callback parameters are untrusted. Stateless installation
    callbacks restart OAuth so an authorization code is only exchanged after
    validating session-bound state.
    """

    name = "github-app"
    title = "GitHub App"
    icon = "github.svg"

    def answers_pending_request(self, data: dict[str, Any]) -> bool:
        # Installation callbacks restart OAuth, including when they carry a
        # state parameter. They never resume a paused pipeline.
        return (
            "installation_id" in data
            or "setup_action" in data
            or super().answers_pending_request(data)
        )

    def auth_complete(self, *args, **kwargs):
        if not self.get_request_state() and all(
            self.data.get(name) for name in ("code", "installation_id", "setup_action")
        ):
            self.process_error(self.data)
            return self.start()

        return super().auth_complete(*args, **kwargs)
