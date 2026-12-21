import json

import responses

from social_core.exceptions import AuthResponseError

from .oauth import BaseAuthUrlTestMixin, OAuth2Test


class PinterestOAuth2Test(OAuth2Test, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.pinterest.PinterestOAuth2"
    user_data_url = "https://api.pinterest.com/v1/me/"
    expected_username = "foobar"
    access_token_body = json.dumps({"access_token": "foobar", "token_type": "bearer"})
    user_data_body = json.dumps(
        {
            "user_id": "4788400174839062",
            "first_name": "Foo",
            "last_name": "Bar",
            "username": "foobar",
        }
    )

    def test_login(self) -> None:
        user = self.do_login()
        self.assertEqual(
            (user.social[0].uid, user.social[0].id_key),
            ("4788400174839062", "user_id"),
        )

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()


class PinterestOAuth2BrokenServerResponseTest(OAuth2Test, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.pinterest.PinterestOAuth2"
    user_data_url = "https://api.pinterest.com/v1/me/"
    expected_username = "foobar"
    access_token_body = json.dumps({"access_token": "foobar", "token_type": "bearer"})
    user_data_body = json.dumps(
        {
            "data": {
                "id": "4788400174839062",
                "first_name": "Foo",
                "last_name": "Bar",
                "url": "https://www.pinterest.com/foobar/",
            }
        }
    )

    def test_login(self) -> None:
        user = self.do_login()
        self.assertEqual(
            (user.social[0].uid, user.social[0].id_key),
            ("4788400174839062", "user_id"),
        )

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()


class PinterestResponseShapeTest(PinterestOAuth2Test):
    """A wrapped profile without the usual fields still loads."""

    def test_wrapped_profile_without_a_url_keeps_an_empty_username(self):
        responses.add(
            responses.GET,
            self.user_data_url,
            status=200,
            body=json.dumps({"data": {"id": "4788400174839062"}}),
        )
        data = self.backend.user_data("foobar")
        self.assertEqual(data["user_id"], "4788400174839062")
        self.assertEqual(data["username"], "")
        self.assertEqual(data["first_name"], "")

    def test_wrapped_profile_derives_the_username_from_the_url(self):
        responses.add(
            responses.GET,
            self.user_data_url,
            status=200,
            body=json.dumps(
                {
                    "data": {
                        "id": "4788400174839062",
                        "url": "https://www.pinterest.com/foobar/",
                        "first_name": "Foo",
                        "last_name": "Bar",
                    }
                }
            ),
        )
        data = self.backend.user_data("foobar")
        self.assertEqual(data["username"], "foobar")
        self.assertEqual(data["first_name"], "Foo")

    def test_data_that_is_not_a_mapping_raises_response_error(self):
        responses.add(
            responses.GET,
            self.user_data_url,
            status=200,
            body=json.dumps({"data": ["unexpected"]}),
        )
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.user_data("foobar")
        self.assertEqual(ctx.exception.claim, "data")

    def test_profile_without_names_keeps_them_empty(self):
        details = self.backend.get_user_details({"user_id": "1", "username": "foobar"})
        self.assertEqual(details["first_name"], "")
        self.assertEqual(details["last_name"], "")
        self.assertEqual(details["username"], "foobar")
