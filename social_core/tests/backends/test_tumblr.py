import json
from urllib.parse import urlencode

from social_core.exceptions import AuthResponseError

from .oauth import OAuth1AuthUrlTestMixin, OAuth1Test


class TumblrOAuth1Test(OAuth1Test, OAuth1AuthUrlTestMixin):
    backend_path = "social_core.backends.tumblr.TumblrOAuth"
    user_data_url = "https://api.tumblr.com/v2/user/info"
    expected_username = "foobar"
    access_token_body = urlencode(
        {"oauth_token": "foobar", "oauth_token_secret": "foobar-secret"}
    )
    request_token_body = urlencode(
        {
            "oauth_token_secret": "foobar-secret",
            "oauth_token": "foobar",
            "oauth_callback_confirmed": "true",
        }
    )
    user_data_body = json.dumps(
        {
            "meta": {"status": 200, "msg": "OK"},
            "response": {
                "user": {
                    "following": 1,
                    "blogs": [
                        {
                            "updated": 0,
                            "description": "",
                            "drafts": 0,
                            "title": "Untitled",
                            "url": "http://foobar.tumblr.com/",
                            "messages": 0,
                            "tweet": "N",
                            "share_likes": True,
                            "posts": 0,
                            "primary": True,
                            "queue": 0,
                            "admin": True,
                            "followers": 0,
                            "ask": False,
                            "facebook": "N",
                            "type": "public",
                            "facebook_opengraph_enabled": "N",
                            "name": "foobar",
                            "uuid": "t:stable-user-uuid",
                        }
                    ],
                    "default_post_format": "html",
                    "name": "foobar",
                    "likes": 0,
                }
            },
        }
    )

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()


class TumblrResponseShapeTest(TumblrOAuth1Test):
    """An error payload without a user object fails cleanly."""

    def test_error_payload_raises_response_error(self):
        # Tumblr answers an error with an empty list in response.
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.get_user_details(
                {"meta": {"status": 401, "msg": "Not Authorized"}, "response": []}
            )
        self.assertEqual(ctx.exception.claim, "response")
        self.assertEqual(ctx.exception.code, "missing_claim")

    def test_response_without_a_user_raises_response_error(self):
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.get_user_details({"meta": {"status": 200}, "response": {}})
        self.assertEqual(ctx.exception.claim, "user")

    def test_user_without_a_primary_blog_keeps_its_name(self):
        details = self.backend.get_user_details(
            {"response": {"user": {"name": "someone", "blogs": []}}}
        )
        self.assertEqual(details["username"], "someone")
        self.assertNotIn("fullname", details)

    def test_primary_blog_supplies_the_fullname(self):
        details = self.backend.get_user_details(
            {
                "response": {
                    "user": {
                        "name": "someone",
                        "blogs": [
                            {"name": "other", "title": "Other", "primary": False},
                            {"name": "someone", "title": "My Blog", "primary": True},
                        ],
                    }
                }
            }
        )
        self.assertEqual(details["username"], "someone")
        self.assertEqual(details["fullname"], "My Blog")
