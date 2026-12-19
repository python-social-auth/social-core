"""
Patreon OAuth2 backend
https://www.patreon.com/platform/documentation/oauth
"""

from typing import Any

from social_core.backends.base import ResponseT_co

from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2


class PatreonOAuth2(BaseOAuth2[ResponseT_co]):
    """Patreon OAuth2 authentication backend"""

    name = "patreon"
    title = "Patreon"
    AUTHORIZATION_URL = "https://www.patreon.com/oauth2/authorize"
    ACCESS_TOKEN_URL = "https://www.patreon.com/api/oauth2/token"
    REVOKE_TOKEN_URL = "https://www.patreon.com/oauth2/revoke"
    REDIRECT_STATE = False
    ID_KEY = "id"
    EXTRA_DATA = [
        ("id", "id"),
    ]

    def get_user_details(self, response):
        details = response.get("attributes") if isinstance(response, dict) else None
        if not isinstance(details, dict):
            raise AuthResponseError(
                self, claim="attributes", code="missing_claim", stage="pipeline"
            )
        return {
            "username": details.get("full_name"),
            "email": details.get("email"),
            "fullname": details.get("full_name"),
            "first_name": details.get("first_name"),
            "last_name": details.get("last_name"),
        }

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        payload = self.get_api(access_token, "identity")
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            raise AuthResponseError(
                self, claim="data", code="missing_claim", stage="user_info"
            )
        return data

    def get_api(self, access_token, suffix):
        return self.get_json(
            f"https://www.patreon.com/api/oauth2/v2/{suffix}",
            headers=self.get_auth_header(access_token),
        )

    def get_auth_header(self, access_token):
        return {"Authorization": f"Bearer {access_token}"}
