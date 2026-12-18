"""
Qiita OAuth2 backend, docs at:
    https://python-social-auth.readthedocs.io/en/latest/backends/qiita.html
    http://qiita.com/api/v2/docs#get-apiv2oauthauthorize
    https://qiita.com/api/v2/docs#get-apiv2authenticated_user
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


class QiitaOAuth2(BaseOAuth2[ResponseT_co]):
    """Qiita OAuth authentication backend"""

    name = "qiita"
    title = "Qiita"
    ID_KEY = "permanent_id"
    LEGACY_ID_KEYS = ("id",)
    MUTABLE_ID_KEYS = ("id",)

    AUTHORIZATION_URL = "https://qiita.com/api/v2/oauth/authorize"
    ACCESS_TOKEN_URL = "https://qiita.com/api/v2/access_tokens"
    ACCESS_TOKEN_PAYLOAD = "json"
    SCOPE_SEPARATOR = " "
    REDIRECT_STATE = True
    EXTRA_DATA = [
        ("description", "description"),
        ("facebook_id", "facebook_id"),
        ("followees_count", "followees_count"),
        ("followers_count", "followers_count"),
        ("github_login_name", "github_login_name"),
        ("id", "id"),
        ("items_count", "items_count"),
        ("linkedin_id", "linkedin_id"),
        ("location", "location"),
        ("name", "name"),
        ("organization", "organization"),
        ("permanent_id", "permanent_id"),
        ("profile_image_url", "profile_image_url"),
        ("team_only", "team_only"),
        ("twitter_screen_name", "twitter_screen_name"),
        ("website_url", "website_url"),
        ("image_monthly_upload_limit", "image_monthly_upload_limit"),
        ("image_monthly_upload_remaining", "image_monthly_upload_remaining"),
    ]

    def auth_complete_params(self, state=None):
        data = super().auth_complete_params(state)
        if "grant_type" in data:
            del data["grant_type"]
        if "redirect_uri" in data:
            del data["redirect_uri"]
        return data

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
        data = super().request_access_token(
            url=url,
            method=method,
            stage=stage,
            headers=headers,
            data=data,
            json=json,
            auth=auth,
            params=params,
        )
        token = data.get("token")
        if not isinstance(token, str) or not token:
            raise AuthResponseError(
                self, claim="token", code="missing_claim", stage=stage
            )
        data["access_token"] = token
        return data

    def get_user_details(self, response):
        """Return user details from Qiita account"""
        return {
            "username": response["id"],
            "fullname": response["name"],
        }

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Loads user data from service"""
        return self.get_json(
            "https://qiita.com/api/v2/authenticated_user",
            headers={"Authorization": f"Bearer {access_token}"},
        )

    def get_user_id(self, details, response):
        """Return user id"""
        id_key = self.id_key()
        if not self.setting("ID_KEY") and self.setting("IDENTIFIED_BY_PERMANENT_ID"):
            id_key = "permanent_id"
        user_id = self.get_user_id_from_sources(response, details, id_key=id_key)
        if isinstance(user_id, bool) or not isinstance(user_id, (str, int)):
            raise AuthResponseError(
                self, claim=id_key, code="invalid_claim", stage="user_info"
            )
        return str(user_id)
