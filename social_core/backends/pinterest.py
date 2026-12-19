"""
Pinterest OAuth2 backend, docs at:
    https://developers.pinterest.com/docs/api/authentication/
"""

from typing import Any

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2


class PinterestOAuth2(BaseOAuth2[ResponseT_co]):
    name = "pinterest"
    title = "Pinterest"
    ID_KEY = "user_id"
    AUTHORIZATION_URL = "https://api.pinterest.com/oauth/"
    ACCESS_TOKEN_URL = "https://api.pinterest.com/v1/oauth/token"
    REDIRECT_STATE = False

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        response = self.get_json(
            "https://api.pinterest.com/v1/me/", params={"access_token": access_token}
        )

        if isinstance(response, dict) and "data" in response:
            data = response["data"]
            if not isinstance(data, dict):
                raise AuthResponseError(
                    self, claim="data", code="missing_claim", stage="user_info"
                )
            url = data.get("url") or ""
            username = url.strip("/").split("/")[-1] if url else ""
            response = {
                "user_id": data.get("id"),
                "first_name": data.get("first_name") or "",
                "last_name": data.get("last_name") or "",
                "username": username,
            }
        return response

    def get_user_details(self, response):
        if not isinstance(response, dict):
            raise AuthResponseError(
                self, claim="user", code="missing_claim", stage="pipeline"
            )
        fullname = None
        first_name = response.get("first_name") or ""
        last_name = response.get("last_name") or ""

        return {
            "username": response.get("username"),
            "email": None,
            "fullname": fullname,
            "first_name": first_name,
            "last_name": last_name,
        }
