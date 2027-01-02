"""
AnyOAuth OAuth2 backend, docs at:
    https://anyoauth.com/docs/integrations/
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthConfigurationError, AuthResponseError

from .oauth import BaseOAuth2PKCE


class AnyOAuth(BaseOAuth2PKCE[ResponseT_co]):
    """AnyOAuth OAuth 2.0 authentication backend.

    AnyOAuth brokers Google, GitHub and passwordless email sign-in behind a
    single OAuth 2.0 API. Authorization requires PKCE with S256 and state.
    """

    name = "anyoauth"
    title = "AnyOAuth"
    ID_KEY = "subject"
    REQUIRES_USER_ID = True
    DEFAULT_BASE_URL = "https://api.anyoauth.com"
    DEFAULT_PROVIDER = "google"
    ALLOWED_PROVIDERS = ("google", "github", "email")
    REDIRECT_STATE = False
    PKCE_DEFAULT_CODE_CHALLENGE_METHOD = "S256"
    DEFAULT_USE_PKCE = True
    EXTRA_DATA = [
        ("subject", "subject"),
        ("provider", "provider"),
        ("username", "username"),
        ("name", "name"),
        ("email", "email"),
        ("emailVerified", "emailVerified"),
        ("avatarUrl", "avatarUrl"),
        ("expires_in", "expires_in"),
        ("scope", "scope"),
    ]

    def base_url(self) -> str:
        base_url = self.setting("BASE_URL", self.DEFAULT_BASE_URL)
        if not isinstance(base_url, str) or not base_url.strip():
            raise AuthConfigurationError(
                self, code="missing_setting", parameter="BASE_URL", stage="begin"
            )
        base_url = base_url.strip().rstrip("/")
        parsed = urlsplit(base_url)
        hostname = (parsed.hostname or "").lower()
        local_http = parsed.scheme == "http" and hostname in {
            "localhost",
            "127.0.0.1",
            "::1",
        }
        if (
            (parsed.scheme != "https" and not local_http)
            or not parsed.netloc
            or parsed.query
            or parsed.fragment
        ):
            raise AuthConfigurationError(
                self, code="invalid_setting", parameter="BASE_URL", stage="begin"
            )
        return base_url

    def provider(self) -> str:
        provider = self.setting("PROVIDER", self.DEFAULT_PROVIDER)
        if not isinstance(provider, str) or provider.strip().lower() not in (
            self.ALLOWED_PROVIDERS
        ):
            raise AuthConfigurationError(
                self,
                "Unsupported AnyOAuth provider.",
                code="invalid_setting",
                parameter="PROVIDER",
                stage="begin",
            )
        return provider.strip().lower()

    def authorization_url(self) -> str:
        return f"{self.base_url()}/authorize"

    def access_token_url(self) -> str:
        return f"{self.base_url()}/v1/token"

    def profile_url(self) -> str:
        return f"{self.base_url()}/v1/profile"

    def auth_params(self, state: str | None = None) -> dict[str, str]:
        provider = self.provider()
        if not self.setting("USE_PKCE", default=self.DEFAULT_USE_PKCE):
            raise AuthConfigurationError(
                self,
                "AnyOAuth requires PKCE.",
                code="invalid_setting",
                parameter="USE_PKCE",
                stage="begin",
            )
        challenge_method = self.setting(
            "PKCE_CODE_CHALLENGE_METHOD", self.PKCE_DEFAULT_CODE_CHALLENGE_METHOD
        )
        if not isinstance(challenge_method, str) or challenge_method.lower() != "s256":
            raise AuthConfigurationError(
                self,
                "AnyOAuth requires PKCE with S256.",
                code="invalid_setting",
                parameter="PKCE_CODE_CHALLENGE_METHOD",
                stage="begin",
            )
        params = super().auth_params(state=state)
        params["provider"] = provider
        params["code_challenge_method"] = "S256"
        return params

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any]:
        """Load the authenticated profile from AnyOAuth."""
        response = self.get_json(
            self.profile_url(),
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
            stage="user_info",
        )
        return self._validate_profile(response)

    def _validate_profile(self, profile: Any) -> dict[str, Any]:
        if not isinstance(profile, dict):
            raise AuthResponseError(self, code="malformed_response", stage="user_info")
        subject = profile.get("subject")
        if not isinstance(subject, str) or not subject.strip():
            raise AuthResponseError(
                self, claim="subject", code="missing_claim", stage="user_info"
            )
        return profile

    def get_user_details(self, response: dict[str, Any]) -> dict[str, Any]:
        profile = self._validate_profile(response)
        return {
            "subject": profile["subject"],
            "username": profile.get("username") or "",
            "email": profile.get("email") or "",
            "fullname": profile.get("name") or "",
            "first_name": None,
            "last_name": None,
        }

    def get_email_verified(self, response: Any) -> bool:
        return isinstance(response, dict) and response.get("emailVerified") is True
