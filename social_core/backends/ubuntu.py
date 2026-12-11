"""
Ubuntu One OpenId backend
"""

from urllib.parse import urlsplit

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .open_id import OpenIdAuth


class UbuntuOpenId(OpenIdAuth[ResponseT_co]):
    name = "ubuntu"
    title = "Ubuntu"
    icon = "ubuntu.svg"
    ID_KEY = "identity_url"
    LEGACY_ID_KEYS = ("nickname",)
    MUTABLE_ID_KEYS = ("nickname",)
    URL = "https://login.ubuntu.com"
    # Ubuntu One asserts identities under its own host, so an identifier that
    # delegates to it from somewhere else must not become the stored UID.
    IDENTITY_URL_PREFIXES = ("https://login.ubuntu.com/",)

    def get_user_id(self, details, response):
        """
        Return the verified OpenID identity URL.
        """
        return self.get_user_id_for_key(details, response, self.id_key())

    def get_user_id_for_key(self, details, response, id_key: str):
        """Return the asserted identity URL only from Ubuntu One's namespace."""
        if id_key == self.PROTOCOL_ID_KEY:
            return self._identity_url(response.identity_url)
        return super().get_user_id_for_key(details, response, id_key)

    def _identity_url(self, identity_url: object) -> str:
        """Return the identity URL, or refuse one outside the provider namespace.

        A verified response can assert an identifier that delegates to the
        provider, and for this backend that URL would become the local UID.
        A fragment is refused as well, because it never identifies the account
        and would otherwise be stored as part of it.
        """
        if not isinstance(identity_url, str) or not self._is_https_url(identity_url):
            raise AuthResponseError(
                self,
                "OpenID identity is not an HTTPS URL",
                claim="identity_url",
                code="invalid_claim",
                stage="user_info",
            )
        if urlsplit(identity_url).fragment or not identity_url.startswith(
            self.IDENTITY_URL_PREFIXES
        ):
            raise AuthResponseError(
                self,
                "OpenID identity is outside the provider namespace",
                claim="identity_url",
                code="invalid_claim",
                stage="user_info",
            )
        return identity_url
