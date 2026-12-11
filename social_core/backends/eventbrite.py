from typing import Any

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2


class EventbriteOAuth2(BaseOAuth2[ResponseT_co]):
    """Eventbrite OAuth2 authentication backend"""

    name = "eventbrite"
    title = "Eventbrite"
    AUTHORIZATION_URL = "https://www.eventbrite.com/oauth/authorize"
    ACCESS_TOKEN_URL = "https://www.eventbrite.com/oauth/token"
    METADATA_URL = "https://www.eventbriteapi.com/v3/users/me"
    STATE_PARAMETER = True
    REDIRECT_STATE = False

    def get_primary_email(self, response) -> dict[str, Any]:
        """Return the primary address entry of an Eventbrite metadata response"""
        emails = response.get("emails") if isinstance(response, dict) else None
        if not isinstance(emails, list):
            raise AuthResponseError(
                self, code="missing_claim", claim="emails", stage="user_info"
            )
        # A profile without a primary entry cannot identify the account, so
        # report it instead of failing inside the pipeline with StopIteration.
        for entry in emails:
            if isinstance(entry, dict) and entry.get("primary"):
                return entry
        raise AuthResponseError(
            self, code="missing_claim", claim="emails.primary", stage="user_info"
        )

    def get_user_details(self, response):
        """Return user details from an Eventbrite metadata response"""
        email = self.get_primary_email(response).get("email")
        if not isinstance(email, str) or not email:
            raise AuthResponseError(
                self,
                code="missing_claim",
                claim="emails.primary.email",
                stage="user_info",
            )

        return {
            "username": email,
            "email": email,
            "first_name": response["first_name"],
            "last_name": response["last_name"],
        }

    def get_email_verified(self, response: Any) -> bool:
        """Return whether the primary Eventbrite address was verified"""
        return self.get_primary_email(response).get("verified") is True

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        """Loads user data and datacenter information from service"""
        return self.get_json(
            self.METADATA_URL, headers={"Authorization": f"Bearer {access_token}"}
        )
