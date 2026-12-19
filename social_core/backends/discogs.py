"""
Discogs OAuth1 backend, docs at:
    https://www.discogs.com/developers/
"""

from typing import Any

from social_core.backends.base import ResponseT_co
from social_core.backends.oauth import BaseOAuth1
from social_core.exceptions import AuthResponseError


class DiscogsOAuth1(BaseOAuth1[ResponseT_co]):
    """
    Implements the OAuth1 authentication mechanism for https://www.discogs.com
    """

    name = "discogs"
    title = "Discogs"

    OAUTH_TOKEN_PARAMETER_NAME = "oauth_token"

    AUTHORIZATION_URL = "https://www.discogs.com/oauth/authorize"
    REQUEST_TOKEN_URL = "https://api.discogs.com/oauth/request_token"
    ACCESS_TOKEN_URL = "https://api.discogs.com/oauth/access_token"

    def get_user_details(self, response) -> dict[str, Any]:
        if not isinstance(response, dict):
            raise AuthResponseError(
                self, claim="user", code="missing_claim", stage="pipeline"
            )
        return {
            "username": response["username"],
            "id": response["id"],
            "profile": response.get("profile") or "",
            "name": response.get("name") or "",
        }

    def user_data(self, access_token: dict, *args, **kwargs) -> dict[str, Any] | None:
        identity = self.get_json(
            "https://api.discogs.com/oauth/identity",
            auth=self.oauth_auth(access_token, stage="user_info"),
        )

        return self.get_json(
            identity["resource_url"],
            auth=self.oauth_auth(access_token, stage="user_info"),
        )
