"""4O2 OAuth2 authentication backend."""

from __future__ import annotations

from typing import Any

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2PKCE


class FourO2OAuth2(BaseOAuth2PKCE[ResponseT_co]):
    """Authenticate with the pairwise subject from 4O2's token endpoint."""

    name = "4o2"
    title = "4O2"
    AUTHORIZATION_URL = "https://4o2.org/auth"
    ACCESS_TOKEN_URL = "https://4o2.org/v1/oauth/token"
    ACCESS_TOKEN_PAYLOAD = "json"
    DEFAULT_SCOPE = ["openid"]
    ID_KEY = "sub"
    PKCE_DEFAULT_CODE_CHALLENGE_METHOD = "S256"
    REDIRECT_STATE = False

    def auth_complete_params(self, state: str | None = None) -> dict[str, str]:
        """Exchange the code using the public app ID and the PKCE verifier."""
        params = super().auth_complete_params(state)
        params["app_id"] = params.pop("client_id")
        del params["client_secret"]
        return params

    def get_user_id(self, details: dict, response: dict[str, Any]) -> str:
        """Return the app-scoped subject from the token response."""
        subject = response.get(self.ID_KEY)
        if not isinstance(subject, str) or not subject:
            raise AuthResponseError(
                self, claim=self.ID_KEY, code="missing_claim", stage="pipeline"
            )
        return subject

    def get_user_details(self, response: dict[str, Any]) -> dict[str, str]:
        """Return empty profile fields for the identity-only response."""
        return {"email": "", "username": ""}
