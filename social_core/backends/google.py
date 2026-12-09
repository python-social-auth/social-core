"""
Google OpenId, OAuth2, and OAuth1 backends, docs at:
    https://python-social-auth.readthedocs.io/en/latest/backends/google.html
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from social_core.backends.base import BaseAuth, ResponseT_co
from social_core.exceptions import (
    AuthConfigurationError,
    AuthCredentialError,
    AuthResponseError,
    ErrorStage,
    SocialAuthBaseException,
)
from social_core.utils import constant_time_compare

from .oauth import BaseOAuth1, BaseOAuth2

if TYPE_CHECKING:
    from collections.abc import Mapping

    from social_core.storage import UserProtocol


class BaseGoogleAuth(BaseAuth[ResponseT_co]):
    LEGACY_ID_KEYS = ("email",)
    MUTABLE_ID_KEYS = ("email",)

    def validate_email_verified(
        self,
        response: Mapping[str, Any] | None,
        *,
        stage: Literal["user_info", "token_validation"] = "user_info",
    ) -> None:
        """Require Google to explicitly confirm email verification."""
        email_verified = (
            response.get("email_verified") if response is not None else None
        )
        if email_verified is not True:
            raise AuthResponseError(
                self,
                "Google did not provide a verified email.",
                code="missing_claim" if email_verified is None else "invalid_claim",
                claim="email_verified",
                stage=stage,
            )

    def get_user_id(self, details, response):
        """Use the configured stable Google account identifier."""
        if self.setting("ID_KEY"):
            return super().get_user_id(details, response)
        if self.setting("USE_UNIQUE_USER_ID", False):
            if "sub" in response:
                return response["sub"]
            return response["id"]
        return super().get_user_id(details, response)

    def allow_unverified_legacy_uid_migration(
        self, old_id_key: str, id_key: str
    ) -> bool:
        """Treat USE_UNIQUE_USER_ID as a configured stable identifier."""
        # Like a configured ID_KEY, it opted out of email identifiers. Only an
        # unkeyed row's current UID can be trusted without stored evidence.
        if old_id_key and self.setting("USE_UNIQUE_USER_ID", False):
            return bool(self.setting("ALLOW_UNVERIFIED_LEGACY_UID_MIGRATION", False))
        return super().allow_unverified_legacy_uid_migration(old_id_key, id_key)

    def get_user_details(self, response):
        """Return user details from Google API account"""
        email = response.get("email", "")

        fullname = response.get("name")
        first_name = response.get("given_name")
        last_name = response.get("family_name")
        return {
            "username": email.split("@", 1)[0],
            "email": email,
            "fullname": fullname,
            "first_name": first_name,
            "last_name": last_name,
        }


class BaseGoogleOAuth2API(BaseGoogleAuth[ResponseT_co]):
    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Return user data from Google API"""
        response = self.get_json(
            "https://www.googleapis.com/oauth2/v3/userinfo",
            headers={
                "Authorization": f"Bearer {access_token}",
            },
        )
        self.validate_email_verified(response)
        return response

    def get_provider_error(
        self,
        data: object,
        *,
        stage: ErrorStage = "callback",
        status_code: int | None = None,
        retry_after: str | None = None,
    ) -> SocialAuthBaseException | None:
        error = super().get_provider_error(
            data, stage=stage, status_code=status_code, retry_after=retry_after
        )
        # Google's userinfo endpoint rejects an access token with a 401
        # invalid_request "Invalid Credentials" instead of RFC 6750's
        # invalid_token, which provider_error reads as a configuration error,
        # so the status decides there.
        if not (
            stage == "user_info"
            and status_code == 401
            and isinstance(error, AuthConfigurationError)
            and error.provider_code == "invalid_request"
        ):
            return error
        return AuthCredentialError(
            self,
            error.detail,
            source="provider_response",
            stage=stage,
            provider_code=error.provider_code,
            status_code=status_code,
            retry_after=retry_after,
        )

    def revoke_token_params(self, token, uid):
        return {"token": token}

    def revoke_token_headers(self, token, uid):
        return {"Content-type": "application/json"}


class GoogleOAuth2(BaseGoogleOAuth2API[ResponseT_co], BaseOAuth2[ResponseT_co]):
    """Google OAuth2 authentication backend"""

    _code_exchange_active: bool = False
    _exchanged_access_token: str | None = None

    name = "google-oauth2"
    title = "Google"
    icon = "google.svg"
    REDIRECT_STATE = False
    ID_KEY = "sub"
    AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/auth"
    ACCESS_TOKEN_URL = "https://accounts.google.com/o/oauth2/token"
    REVOKE_TOKEN_URL = "https://accounts.google.com/o/oauth2/revoke"
    REVOKE_TOKEN_METHOD: Literal["GET", "POST", "DELETE"] = "GET"
    # The order of the default scope is important
    DEFAULT_SCOPE = ["openid", "email", "profile"]
    EXTRA_DATA = [
        ("sub", "sub"),
        ("refresh_token", "refresh_token", True),
        ("expires_in", "expires_in"),
        ("token_type", "token_type", True),
    ]

    def get_audience(self) -> list[str]:
        """Return the client IDs accepted for directly supplied access tokens."""
        audience = self.setting("AUDIENCE", default=[self.setting("KEY")])
        values = [audience] if isinstance(audience, str) else audience
        if (
            not isinstance(values, (list, tuple, set))
            or not values
            or any(not isinstance(value, str) or not value for value in values)
        ):
            raise AuthConfigurationError(
                self,
                parameter="AUDIENCE",
                code="invalid_setting",
                stage="token_validation",
            )
        return list(values)

    def validate_token_audience(self, access_token: str) -> None:
        """Require Google to have issued the access token to an accepted client."""
        accepted_audiences = self.get_audience()
        token_info = self.get_json(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"access_token": access_token},
            stage="token_validation",
        )
        audience = token_info.get("aud") if isinstance(token_info, dict) else None
        if not isinstance(audience, str) or audience not in accepted_audiences:
            raise AuthResponseError(
                self,
                "Google access token was not issued to an accepted client.",
                code="missing_claim" if audience is None else "invalid_claim",
                claim="aud",
                stage="token_validation",
            )

    def do_auth(
        self, access_token: str, *args: Any, **kwargs: Any
    ) -> UserProtocol | ResponseT_co | None:
        """Finish the auth process once the access_token was retrieved"""
        exchanged_token = getattr(self, "_exchanged_access_token", None)
        self._exchanged_access_token = None
        if not (
            getattr(self, "_code_exchange_active", False)
            and isinstance(exchanged_token, str)
            and constant_time_compare(access_token, exchanged_token)
        ):
            # A caller can supply ``response`` as well as the access token;
            # only this backend's own code exchange establishes provenance.
            self.validate_token_audience(access_token)
        return super().do_auth(access_token, *args, **kwargs)

    def get_access_token(self, response: dict[str, Any]) -> str:
        access_token = super().get_access_token(response)
        if getattr(self, "_code_exchange_active", False):
            self._exchanged_access_token = access_token
        return access_token

    def auth_complete(
        self, *args: Any, **kwargs: Any
    ) -> UserProtocol | ResponseT_co | None:
        self._code_exchange_active = True
        try:
            return super().auth_complete(*args, **kwargs)
        finally:
            self._code_exchange_active = False
            self._exchanged_access_token = None


class GoogleOAuth(BaseGoogleAuth[ResponseT_co], BaseOAuth1[ResponseT_co]):
    """Google OAuth authorization mechanism"""

    name = "google-oauth"
    title = "Google"
    icon = "google.svg"
    ID_KEY = "id"
    AUTHORIZATION_URL = "https://www.google.com/accounts/OAuthAuthorizeToken"
    REQUEST_TOKEN_URL = "https://www.google.com/accounts/OAuthGetRequestToken"
    ACCESS_TOKEN_URL = "https://www.google.com/accounts/OAuthGetAccessToken"
    DEFAULT_SCOPE = ["https://www.googleapis.com/auth/userinfo#email"]
    EXTRA_DATA = [("id", "id")]

    def user_data(self, access_token: dict, *args, **kwargs) -> dict[str, Any] | None:
        """Return user data from Google API"""
        return self.get_querystring(
            "https://www.googleapis.com/userinfo/email",
            auth=self.oauth_auth(access_token, stage="user_info"),
        )

    def get_key_and_secret(self):
        """
        Return Google OAuth Consumer Key and Consumer Secret pair

        Uses anonymous by default, beware that this marks the application as
        not registered and a security badge is displayed on authorization page.
        https://developers.google.com/identity/protocols/oauth2
        """
        key_secret = super().get_key_and_secret()
        if key_secret == (None, None):
            key_secret = ("anonymous", "anonymous")
        return key_secret
