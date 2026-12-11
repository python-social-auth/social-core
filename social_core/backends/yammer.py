"""
Yammer OAuth2 production and staging backends, docs at:
    https://python-social-auth.readthedocs.io/en/latest/backends/yammer.html
"""

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2


class YammerOAuth2(BaseOAuth2[ResponseT_co]):
    name = "yammer"
    title = "Microsoft Viva Engage"
    AUTHORIZATION_URL = "https://www.yammer.com/dialog/oauth"
    ACCESS_TOKEN_URL = "https://www.yammer.com/oauth2/access_token"
    EXTRA_DATA = [("id", "id"), ("expires", "expires"), ("mugshot_url", "mugshot_url")]

    def get_access_token(self, response):
        token = response.get("access_token")
        if isinstance(token, dict):
            return super().get_access_token({"access_token": token.get("token")})
        return super().get_access_token(response)

    def get_user_id(self, details, response):
        return self.get_user_id_from_sources(
            response.get("user"), details, response.get("access_token")
        )

    def get_contact_email(self, user) -> str:
        """Return the first usable address in a Yammer profile"""
        contact = user.get("contact") if isinstance(user, dict) else None
        addresses = (
            contact.get("email_addresses") if isinstance(contact, dict) else None
        )
        if not isinstance(addresses, list):
            raise AuthResponseError(
                self,
                code="missing_claim",
                claim="contact.email_addresses",
                stage="user_info",
            )
        # A guest or fake-email account can carry an empty address list.
        for entry in addresses:
            if isinstance(entry, dict):
                address = entry.get("address")
                if isinstance(address, str) and address.strip():
                    return address.strip()
        raise AuthResponseError(
            self,
            code="missing_claim",
            claim="contact.email_addresses.address",
            stage="user_info",
        )

    def get_user_details(self, response):
        username = response["user"]["name"]
        fullname = response["user"]["full_name"]
        first_name = response["user"]["first_name"]
        last_name = response["user"]["last_name"]
        email = self.get_contact_email(response["user"])
        mugshot_url = response["user"]["mugshot_url"]
        return {
            "username": username,
            "email": email,
            "fullname": fullname,
            "first_name": first_name,
            "last_name": last_name,
            "picture_url": mugshot_url,
        }


class YammerStagingOAuth2(YammerOAuth2[ResponseT_co]):
    name = "yammer-staging"
    title = "Microsoft Viva Engage (Staging)"
    AUTHORIZATION_URL = "https://www.staging.yammer.com/dialog/oauth"
    ACCESS_TOKEN_URL = "https://www.staging.yammer.com/oauth2/access_token"
    REQUEST_TOKEN_URL = "https://www.staging.yammer.com/oauth2/request_token"
