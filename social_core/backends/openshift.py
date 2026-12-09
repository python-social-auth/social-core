"""
Openshift OAuth2 backend
"""

from typing import Any, cast
from urllib.parse import urljoin

from social_core.backends.base import ResponseT_co
from social_core.utils import append_slash

from .oauth import BaseOAuth2


class OpenshiftOAuth2(BaseOAuth2[ResponseT_co]):
    name = "openshift"
    title = "OpenShift"
    ID_KEY = "uid"

    def access_token_url(self):
        return urljoin(append_slash(cast("str", self.setting("URL"))), "oauth/token")

    def authorization_url(self):
        return urljoin(
            append_slash(cast("str", self.setting("URL"))), "oauth/authorize"
        )

    def get_user_id(self, details, response):
        return self.get_user_id_from_sources(response.get("metadata"), details)

    def get_user_details(self, response: dict[str, Any]) -> dict[str, Any]:
        """Return user details from openshift account"""
        details = {"username": response["metadata"]["name"]}
        if (email := response.get("email")) is not None:
            details["email"] = email
        return details

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Loads user data from service"""
        headers = {"Authorization": f"Bearer {access_token}"}

        return self.request(
            urljoin(append_slash(cast("str", self.setting("URL"))), "oapi/v1/users/~"),
            headers=headers,
        ).json()
