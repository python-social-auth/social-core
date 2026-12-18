from typing import Any

from social_core.backends.base import ResponseT_co
from social_core.exceptions import AuthResponseError

from .oauth import BaseOAuth2


class MonzoOAuth2(BaseOAuth2[ResponseT_co]):
    """
    Monzo OAuth2 authentication backend.
    """

    name = "monzo"
    title = "Monzo"
    ID_KEY = "user_id"
    REQUIRES_USER_ID = True
    EXTRA_DATA = [("user_id", "user_id")]

    AUTHORIZATION_URL = "https://auth.getmondo.co.uk/"
    ACCESS_TOKEN_URL = "https://api.monzo.com/oauth2/token"
    REDIRECT_STATE = False

    def get_user_details(self, response):
        accounts = response.get("accounts") if isinstance(response, dict) else None
        if not isinstance(accounts, list) or not accounts:
            raise AuthResponseError(
                self, code="missing_claim", claim="accounts", stage="user_info"
            )
        account = accounts[0]
        fullname = account.get("description") if isinstance(account, dict) else None
        if not isinstance(fullname, str) or not fullname:
            raise AuthResponseError(
                self,
                code="missing_claim",
                claim="accounts.description",
                stage="user_info",
            )
        return {
            "username": str(response.get("user_id")),
            "fullname": fullname,
            "first_name": None,
            "last_name": None,
        }

    def user_data(self, access_token: str, *args, **kwargs) -> dict[str, Any] | None:
        return self.get_json(
            "https://api.monzo.com/accounts",
            headers={"Authorization": f"Bearer {access_token}"},
        )
