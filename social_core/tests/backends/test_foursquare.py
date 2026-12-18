import json

from social_core.exceptions import AuthResponseError

from .oauth import BaseAuthUrlTestMixin, OAuth2Test


class FoursquareOAuth2Test(OAuth2Test, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.foursquare.FoursquareOAuth2"
    user_data_url = "https://api.foursquare.com/v2/users/self"
    expected_username = "FooBar"
    access_token_body = json.dumps({"access_token": "foobar", "token_type": "bearer"})
    user_data_body = json.dumps(
        {
            "notifications": [{"item": {"unreadCount": 0}, "type": "notificationTray"}],
            "meta": {
                "errorType": "deprecated",
                "code": 200,
                "errorDetail": "Please provide an API version to avoid future "
                "errors.See http://bit.ly/vywCav",
            },
            "response": {
                "user": {
                    "photo": "https://is0.4sqi.net/userpix_thumbs/BYKIT01VN4T4BISN.jpg",
                    "pings": False,
                    "homeCity": "Foo, Bar",
                    "id": "1010101",
                    "badges": {"count": 0, "items": []},
                    "friends": {
                        "count": 1,
                        "groups": [
                            {
                                "count": 0,
                                "items": [],
                                "type": "friends",
                                "name": "Mutual friends",
                            },
                            {
                                "count": 1,
                                "items": [
                                    {
                                        "bio": "",
                                        "gender": "male",
                                        "firstName": "Baz",
                                        "relationship": "friend",
                                        "photo": "https://is0.4sqi.net/userpix_thumbs/"
                                        "BYKIT01VN4T4BISN.jpg",
                                        "lists": {
                                            "groups": [
                                                {
                                                    "count": 1,
                                                    "items": [],
                                                    "type": "created",
                                                }
                                            ]
                                        },
                                        "homeCity": "Baz, Qux",
                                        "lastName": "Qux",
                                        "tips": {"count": 0},
                                        "id": "10101010",
                                    }
                                ],
                                "type": "others",
                                "name": "Other friends",
                            },
                        ],
                    },
                    "referralId": "u-1010101",
                    "tips": {"count": 0},
                    "type": "user",
                    "todos": {"count": 0},
                    "bio": "",
                    "relationship": "self",
                    "lists": {"groups": [{"count": 1, "items": [], "type": "created"}]},
                    "photos": {"count": 0, "items": []},
                    "checkinPings": "off",
                    "scores": {"max": 0, "checkinsCount": 0, "goal": 50, "recent": 0},
                    "checkins": {"count": 0},
                    "firstName": "Foo",
                    "gender": "male",
                    "contact": {"email": "foo@bar.com"},
                    "lastName": "Bar",
                    "following": {"count": 0},
                    "requests": {"count": 0},
                    "mayorships": {"count": 0, "items": []},
                }
            },
        }
    )

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()


class FoursquareProfileShapeTest(OAuth2Test):
    """A profile that does not carry the expected keys fails cleanly."""

    backend_path = "social_core.backends.foursquare.FoursquareOAuth2"
    user_data_url = "https://api.foursquare.com/v2/users/self"
    expected_username = "FooBar"
    access_token_body = json.dumps({"access_token": "foobar", "token_type": "bearer"})
    user_data_body = json.dumps({"response": {"user": {"id": "1"}}})

    def test_missing_user_raises_response_error(self):
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.get_user_details({"response": {}})
        self.assertEqual(ctx.exception.claim, "user")
        self.assertEqual(ctx.exception.code, "missing_claim")

    def test_response_without_the_wrapper_raises_response_error(self):
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.get_user_details({"meta": {"code": 200}})
        self.assertEqual(ctx.exception.claim, "user")

    def test_user_without_contact_keeps_an_empty_email(self):
        details = self.backend.get_user_details(
            {"response": {"user": {"firstName": "Foo", "lastName": "Bar"}}}
        )
        self.assertEqual(details["email"], "")
        self.assertEqual(details["username"], "Foo Bar")

    def test_contact_without_email_keeps_an_empty_email(self):
        details = self.backend.get_user_details(
            {"response": {"user": {"contact": {}, "firstName": "Foo"}}}
        )
        self.assertEqual(details["email"], "")

    def test_contact_with_a_non_string_email_keeps_an_empty_email(self):
        details = self.backend.get_user_details(
            {"response": {"user": {"contact": {"email": 5}, "firstName": "Foo"}}}
        )
        self.assertEqual(details["email"], "")
