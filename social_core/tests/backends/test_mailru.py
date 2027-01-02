import json

import responses

from social_core.exceptions import AuthResponseError

from .oauth import BaseAuthUrlTestMixin, OAuth2Test


class MRGOAuth2Test(OAuth2Test, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.mailru.MRGOAuth2"
    user_data_url = "https://oauth.mail.ru/userinfo"
    expected_username = "FooBar"
    access_token_body = json.dumps({"access_token": "foobar", "token_type": "bearer"})
    user_data_body = json.dumps(
        {
            "id": "mailru-user-id",
            "first_name": "Foo",
            "last_name": "Bar",
            "name": "Foo Bar",
            "locale": "ru_RU",
            "email": "foobar@example.com",
            "birthday": "11.07.1970",
            "gender": "m",
            "image": "http://cs7003.vk.me/v7003815/22a1/xgG9fb-IJ3Y.jpg",
        }
    )

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()


class MailruOAuth2Test(OAuth2Test, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.mailru.MailruOAuth2"
    user_data_url = "https://www.appsmail.ru/platform/api"
    expected_username = "FooBar"
    access_token_body = json.dumps({"access_token": "foobar", "token_type": "bearer"})
    user_data_body = json.dumps(
        [
            {
                "uid": "123",
                "first_name": "Foo",
                "last_name": "Bar",
                "nick": "FooBar",
                "email": "foobar@example.com",
            }
        ]
    )

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()


class MailruResponseShapeTest(MailruOAuth2Test):
    """An error answer or a profile without names still loads."""

    def test_error_answer_raises_response_error(self):
        # The platform API answers a failure with an object, not a list.
        responses.add(
            responses.GET,
            self.user_data_url,
            status=200,
            body=json.dumps({"error": {"error_code": 1, "error_msg": "Invalid"}}),
        )
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.user_data("foobar")
        self.assertEqual(ctx.exception.claim, "data")
        self.assertEqual(ctx.exception.code, "missing_claim")

    def test_empty_answer_raises_response_error(self):
        responses.add(
            responses.GET, self.user_data_url, status=200, body=json.dumps([])
        )
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.user_data("foobar")
        self.assertEqual(ctx.exception.claim, "data")

    def test_profile_without_names_keeps_them_empty(self):
        details = self.backend.get_user_details({"uid": "123", "nick": "FooBar"})
        self.assertEqual(details["first_name"], "")
        self.assertEqual(details["last_name"], "")
        self.assertEqual(details["email"], "")
        self.assertEqual(details["username"], "FooBar")

    def test_profile_names_are_decoded(self):
        details = self.backend.get_user_details(
            {
                "uid": "123",
                "first_name": "Foo%20",
                "last_name": "Bar",
                "nick": "FooBar",
                "email": "foo%40example.com",
            }
        )
        self.assertEqual(details["first_name"], "Foo ")
        self.assertEqual(details["email"], "foo@example.com")
