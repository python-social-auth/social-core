from __future__ import annotations

from typing import Any
from unittest import TestCase

from social_core.backends.openshift import OpenshiftOAuth2


class OpenshiftOAuth2UserDetailsTest(TestCase):
    def get_details(self, response: dict[str, Any]) -> dict[str, Any]:
        backend = OpenshiftOAuth2.__new__(OpenshiftOAuth2)
        return backend.get_user_details(response)

    def test_email_shaped_login_name_is_not_used_as_email(self) -> None:
        details = self.get_details(
            {"metadata": {"name": "login@example.test", "uid": "user-1"}}
        )

        self.assertEqual(details["username"], "login@example.test")
        self.assertNotIn("email", details)

    def test_explicit_email_claim_is_preserved(self) -> None:
        details = self.get_details(
            {
                "metadata": {"name": "developer", "uid": "user-1"},
                "email": "developer@example.test",
            }
        )

        self.assertEqual(
            details,
            {"username": "developer", "email": "developer@example.test"},
        )
