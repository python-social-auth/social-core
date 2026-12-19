"""
Drip OAuth2 association backend, docs at:
    https://python-social-auth.readthedocs.io/en/latest/backends/drip.html
"""

from typing import Any

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2


class DripOAuth(BaseOAuth2[ResponseT_co]):
    name = "drip"
    title = "Drip"
    ASSOCIATION_ONLY = True
    ID_KEY = "email"
    AUTHORIZATION_URL = "https://www.getdrip.com/oauth/authorize"
    ACCESS_TOKEN_URL = "https://www.getdrip.com/oauth/token"

    def get_user_id(self, details, response):
        id_key = self.id_key()
        users = response.get("users")
        user = users[0] if users else None
        return self.get_user_id_from_sources(user, details, id_key=id_key)

    def get_user_details(self, response):
        users = response.get("users")
        user = users[0] if users else None
        if not isinstance(user, dict):
            raise AuthResponseError(
                self, claim="users", code="missing_claim", stage="pipeline"
            )
        email = user.get("email")
        if not isinstance(email, str) or not email:
            raise AuthResponseError(
                self, claim="email", code="missing_claim", stage="pipeline"
            )
        return {
            "email": email,
            "fullname": user.get("name"),
            "username": email,
        }

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        return self.get_json(
            "https://api.getdrip.com/v2/user",
            headers={"Authorization": f"Bearer {access_token}"},
        )
