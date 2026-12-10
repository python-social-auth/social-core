"""
LoginRadius BaseOAuth2 backend, docs at:
    https://python-social-auth.readthedocs.io/en/latest/backends/loginradius.html
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2

if TYPE_CHECKING:
    from collections.abc import Mapping

    from requests.auth import AuthBase

    from social_core.exceptions import ErrorStage


class LoginRadiusAuth(BaseOAuth2[ResponseT_co]):
    """LoginRadius BaseOAuth2 authentication backend."""

    name = "loginradius"
    title = "LoginRadius"
    ID_KEY = "ID"
    ACCESS_TOKEN_URL = "https://api.loginradius.com/api/v2/access_token"
    PROFILE_URL = "https://api.loginradius.com/api/v2/userprofile"
    REDIRECT_STATE = True
    STATE_PARAMETER = False

    def uses_redirect(self) -> bool:
        """Return False because we return HTML instead."""
        return False

    def auth_html(self):
        key, _secret = self.get_key_and_secret()
        state = self.get_or_create_state()
        tpl = self.setting("TEMPLATE", "loginradius.html")
        return self.strategy.render_html(
            tpl=tpl,
            context={
                "backend": self,
                "LOGINRADIUS_KEY": key,
                "LOGINRADIUS_REDIRECT_STATE": state,
                "LOGINRADIUS_REDIRECT_URL": self.get_redirect_uri(state),
            },
        )

    def request_access_token(
        self,
        url: str,
        method: Literal["GET", "POST", "DELETE"] = "GET",
        headers: Mapping[str, str | bytes] | None = None,
        data: dict | None = None,
        json: dict | None = None,
        auth: tuple[str, str] | AuthBase | None = None,
        params: dict | None = None,
        *,
        stage: ErrorStage = "token_exchange",
    ) -> dict[Any, Any]:
        return super().request_access_token(
            url,
            method=method,
            stage=stage,
            headers=headers,
            data=data,
            json=json,
            auth=auth,
            params={
                "token": self.data.get("token"),
                "secret": self.setting("SECRET"),
            },
        )

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Loads user data from service. Implement in subclass."""
        return self.get_json(
            self.PROFILE_URL,
            params={"access_token": access_token},
            data=self.auth_complete_params(self.get_request_state()),
            headers=self.auth_headers(),
            method="GET",
        )

    def get_user_details(self, response):
        """Must return user details in a know internal struct:
        {'username': <username if any>,
         'email': <user email if any>,
         'fullname': <user full name if any>,
         'first_name': <user first name if any>,
         'last_name': <user last name if any>}
        """
        return {
            "username": response["NickName"] or "",
            "email": response["Email"][0]["Value"] or "",
            "fullname": response["FullName"],
            "first_name": response["FirstName"],
            "last_name": response["LastName"],
        }

    def get_user_id(self, details, response) -> str:
        """Return a unique ID for the current user, by default from server
        response. Since LoginRadius handles multiple providers, we need to
        distinguish them to prevent conflicts."""
        provider = response.get("Provider")
        if not isinstance(provider, str) or not provider:
            raise AuthResponseError(
                self, claim="Provider", code="missing_claim", stage="user_info"
            )
        user_id = self.get_user_id_from_sources(response, details)
        return f"{provider}-{user_id}"
