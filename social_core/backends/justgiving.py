from __future__ import annotations

from typing import TYPE_CHECKING, Any

from requests.auth import HTTPBasicAuth

from social_core.backends.base import ResponseT_co
from social_core.utils import handle_http_errors

from .oauth import BaseOAuth2

if TYPE_CHECKING:
    from social_core.storage import UserProtocol


class JustGivingOAuth2(BaseOAuth2[ResponseT_co]):
    """Just Giving OAuth authentication backend"""

    name = "justgiving"
    title = "JustGiving"
    ID_KEY = "userId"
    AUTHORIZATION_URL = "https://identity.justgiving.com/connect/authorize"
    ACCESS_TOKEN_URL = "https://identity.justgiving.com/connect/token"
    USER_DATA_URL = "https://api.justgiving.com/v1/account"
    DEFAULT_SCOPE = ["openid", "account", "profile", "email", "fundraise"]

    def get_user_details(self, response):
        """Return user details from Just Giving account"""
        fullname = None
        first_name = response.get("firstName")
        last_name = response.get("lastName")
        return {
            "username": response.get("email"),
            "email": response.get("email"),
            "fullname": fullname,
            "first_name": first_name,
            "last_name": last_name,
        }

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Loads user data from service"""
        key, secret = self.get_key_and_secret()
        return self.get_json(
            self.USER_DATA_URL,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "x-application-key": secret,
                "x-api-key": key,
            },
        )

    @handle_http_errors
    def auth_complete(self, *args, **kwargs) -> UserProtocol | ResponseT_co | None:
        """Completes login process, must return user instance"""
        state = self.validate_state()
        self.process_error(self.data)

        key, secret = self._basic_auth_credentials()
        response = self.request_access_token(
            self.access_token_url(),
            data=self.auth_complete_params(state),
            headers=self.auth_headers(),
            auth=HTTPBasicAuth(key, secret),
            method=self.ACCESS_TOKEN_METHOD,
        )
        return self.do_auth(
            self.get_access_token(response), *args, response=response, **kwargs
        )
