import json

import responses

from social_core.exceptions import AuthResponseError

from .oauth import BaseAuthUrlTestMixin, OAuth2Test


class PatreonOAuth2Test(OAuth2Test, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.patreon.PatreonOAuth2"
    user_data_url = "https://www.patreon.com/api/oauth2/v2/identity"
    expected_username = "JohnInterwebs"
    access_token_body = json.dumps(
        {
            "access_token": "foobar",
            "token_type": "bearer",
        }
    )
    user_data_body = json.dumps(
        {
            "data": {
                "relationships": {
                    "pledges": {"data": [{"type": "pledge", "id": "123456"}]}
                },
                "attributes": {
                    "last_name": "Interwebs",
                    "is_suspended": False,
                    "has_password": True,
                    "full_name": "John Interwebs",
                    "is_nuked": False,
                    "first_name": "John",
                    "social_connections": {
                        "spotify": None,
                        "discord": None,
                        "twitter": None,
                        "youtube": None,
                        "facebook": None,
                        "deviantart": None,
                        "twitch": None,
                    },
                    "twitter": None,
                    "is_email_verified": True,
                    "facebook_id": None,
                    "email": "john@example.com",
                    "facebook": None,
                    "thumb_url": "https://c8.patreon.com/100/123456",
                    "vanity": None,
                    "about": None,
                    "is_deleted": False,
                    "created": "2017-05-05T05:16:34+00:00",
                    "url": "https://www.patreon.com/user?u=123456",
                    "gender": 0,
                    "youtube": None,
                    "discord_id": None,
                    "image_url": "https://c8.patreon.com/400/123456",
                    "twitch": None,
                },
                "type": "user",
                "id": "123456",
            }
        }
    )

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()


class PatreonResponseShapeTest(PatreonOAuth2Test):
    """A response without the expected wrapper fails cleanly."""

    def test_identity_without_data_raises_response_error(self):
        responses.add(
            responses.GET,
            self.user_data_url,
            status=200,
            body=json.dumps({"errors": [{"code": 1, "detail": "Unauthorized"}]}),
        )
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.user_data("foobar")
        self.assertEqual(ctx.exception.claim, "data")
        self.assertEqual(ctx.exception.code, "missing_claim")

    def test_identity_with_data_returns_it(self):
        responses.add(
            responses.GET,
            self.user_data_url,
            status=200,
            body=json.dumps({"data": {"type": "user", "id": "123456"}}),
        )
        self.assertEqual(
            self.backend.user_data("foobar"), {"type": "user", "id": "123456"}
        )

    def test_user_without_attributes_raises_response_error(self):
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.get_user_details({"type": "user", "id": "123456"})
        self.assertEqual(ctx.exception.claim, "attributes")
        self.assertEqual(ctx.exception.code, "missing_claim")

    def test_attributes_that_are_not_a_mapping_raise_response_error(self):
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.get_user_details({"attributes": "not-a-dict"})
        self.assertEqual(ctx.exception.claim, "attributes")

    def test_user_details_come_from_the_attributes(self):
        details = self.backend.get_user_details(
            {"attributes": {"full_name": "A B", "email": "a@example.com"}}
        )
        self.assertEqual(details["fullname"], "A B")
        self.assertEqual(details["username"], "A B")
        self.assertEqual(details["email"], "a@example.com")
