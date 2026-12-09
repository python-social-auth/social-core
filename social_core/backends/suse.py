"""
openSUSE authentication backends, docs at:
    https://python-social-auth.readthedocs.io/en/latest/backends/suse.html
"""

from urllib.parse import urlsplit

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthConfigurationError

from .open_id import OpenIdAuth
from .open_id_connect import OpenIdConnectAuth


class OpenSUSEOpenIdConnect(OpenIdConnectAuth[ResponseT_co]):
    """Authenticate with a registered SUSEID OpenID Connect application."""

    name = "opensuse-oidc"
    title = "openSUSE"
    icon = "opensuse.svg"
    JWT_ALGORITHMS = ["ES256"]

    def oidc_endpoint(self) -> str:
        endpoint = super().oidc_endpoint()
        if endpoint is None or endpoint == "":
            raise AuthConfigurationError(
                self, parameter="OIDC_ENDPOINT", code="missing_setting"
            )
        try:
            parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
        except ValueError:
            parsed = None
        if parsed is None or parsed.scheme != "https" or not parsed.hostname:
            raise AuthConfigurationError(
                self, parameter="OIDC_ENDPOINT", code="invalid_setting"
            )
        return endpoint.rstrip("/")

    def get_key_and_secret(self) -> tuple[str, str]:
        key, secret = super().get_key_and_secret()
        for parameter, value in (("KEY", key), ("SECRET", secret)):
            if not value:
                raise AuthConfigurationError(
                    self, parameter=parameter, code="missing_setting"
                )
        return key, secret


class OpenSUSEOpenId(OpenIdAuth[ResponseT_co]):
    name = "opensuse"
    title = "openSUSE"
    icon = "opensuse.svg"
    ID_KEY = "identity_url"
    LEGACY_ID_KEYS = ("nickname",)
    MUTABLE_ID_KEYS = ("nickname",)
    URL = "https://www.opensuse.org/openid/user/"

    def get_user_id(self, details, response):
        """
        Return the verified OpenID identity URL.
        """
        return self.get_user_id_for_key(details, response, self.id_key())
