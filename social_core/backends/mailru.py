"""
Mail.ru OAuth2 backend, docs at:
    https://python-social-auth.readthedocs.io/en/latest/backends/mailru.html
"""

from hashlib import md5
from typing import Any
from urllib.parse import unquote

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2


class MailruOAuth2(BaseOAuth2[ResponseT_co]):
    """Mail.ru authentication backend"""

    name = "mailru-oauth2"
    title = "Mail.ru"
    ID_KEY = "uid"
    AUTHORIZATION_URL = "https://connect.mail.ru/oauth/authorize"
    ACCESS_TOKEN_URL = "https://connect.mail.ru/oauth/token"
    EXTRA_DATA = [("refresh_token", "refresh_token"), ("expires_in", "expires_in")]

    def get_user_details(self, response):
        """Return user details from Mail.ru request"""
        if not isinstance(response, dict):
            raise AuthResponseError(
                self, claim="user", code="missing_claim", stage="pipeline"
            )
        fullname = None
        first_name = unquote(response.get("first_name", ""))
        last_name = unquote(response.get("last_name", ""))
        return {
            "username": unquote(response.get("nick", "")),
            "email": unquote(response.get("email", "")),
            "fullname": fullname,
            "first_name": first_name,
            "last_name": last_name,
        }

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Return user data from Mail.ru REST API"""
        key, secret = self.get_key_and_secret()
        data: dict[str, str] = {
            "method": "users.getInfo",
            "session_key": access_token,
            "app_id": key,
            "secure": "1",
        }
        param_list = sorted(f"{item}={value}" for item, value in data.items())
        # Usage of md5 is mandated by the API: https://api.mail.ru/docs/guides/restapi/#client
        data["sig"] = md5(("".join(param_list) + secret).encode("utf-8")).hexdigest()  # ruff: ignore[hashlib-insecure-hash-function]
        payload = self.get_json("https://www.appsmail.ru/platform/api", params=data)
        if not isinstance(payload, list) or not payload:
            raise AuthResponseError(
                self, claim="data", code="missing_claim", stage="user_info"
            )
        user = payload[0]
        if not isinstance(user, dict):
            raise AuthResponseError(
                self, claim="user", code="missing_claim", stage="user_info"
            )
        return user


class MRGOAuth2(BaseOAuth2[ResponseT_co]):
    name = "mailru"
    title = "Mail.ru"
    ID_KEY = "id"
    LEGACY_ID_KEYS = ("email",)
    MUTABLE_ID_KEYS = ("email",)
    AUTHORIZATION_URL = "https://oauth.mail.ru/login"
    ACCESS_TOKEN_URL = "https://oauth.mail.ru/token"
    EXTRA_DATA = [
        ("id", "id"),
        ("refresh_token", "refresh_token"),
        ("expires_in", "expires_in"),
    ]
    REDIRECT_STATE = False

    def get_user_details(self, response):
        return {
            "gender": response.get("gender"),
            "fullname": response.get("name"),
            "username": response.get("name"),
            "first_name": response.get("first_name"),
            "last_name": response.get("last_name"),
            "locale": response.get("locale"),
            "email": response.get("email"),
            "address": response.get("address"),
            "birthday": response.get("birthday"),
            "image": response.get("image"),
        }

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        return self.get_json(
            "https://oauth.mail.ru/userinfo", params={"access_token": access_token}
        )
