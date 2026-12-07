from typing import cast

from social_core.tests.models import User
from social_core.utils import PARTIAL_TOKEN_SESSION_NAME

from .legacy import BaseLegacyTest


class UsernameTest(BaseLegacyTest):
    backend_path = "social_core.backends.username.UsernameAuth"
    expected_username = "foobar"
    response_body = "username=foobar"
    form = """
    <form method="post" action="{0}">
        <input name="username" type="text">
        <button>Submit</button>
    </form>
    """

    def test_login(self) -> None:
        self.do_login()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()

    def test_partial_pipeline_keeps_generated_username(self) -> None:
        User(username="foobar")
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_PIPELINE": (
                    "social_core.pipeline.social_auth.social_details",
                    "social_core.pipeline.social_auth.social_uid",
                    "social_core.pipeline.social_auth.social_user",
                    "social_core.pipeline.user.get_username",
                    "social_core.tests.pipeline.ask_for_password",
                    "social_core.pipeline.user.create_user",
                    "social_core.pipeline.social_auth.associate_user",
                )
            }
        )
        self.do_start()
        self.strategy.session_set("password", "foobar")
        token = self.strategy.session_pop(PARTIAL_TOKEN_SESSION_NAME)
        user = cast("User", self.resume_partial_with_new_request(token))
        self.assertNotEqual(user.username, "foobar")
        self.assertTrue(user.username.startswith("foobar"))
