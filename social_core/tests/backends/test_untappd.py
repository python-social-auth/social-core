import json
from unittest.mock import patch

from social_core.exceptions import AuthResponseError

from .oauth import BaseAuthUrlTestMixin, OAuth2StateTestMixin, OAuth2Test


class UntappdOAuth2Test(OAuth2Test, OAuth2StateTestMixin, BaseAuthUrlTestMixin):
    backend_path = "social_core.backends.untappd.UntappdOAuth2"
    user_data_url = "https://api.untappd.com/v4/user/info/"
    expected_username = "ada"
    access_token_body = json.dumps(
        {"meta": {"http_code": 200}, "response": {"access_token": "foobar"}}
    )
    user_data_body = json.dumps(
        {
            "meta": {"http_code": 200},
            "response": {
                "user": {
                    "id": "123",
                    "user_name": "ada",
                    "first_name": "Ada",
                    "last_name": "Lovelace",
                    "settings": {"email_address": "ada@example.com"},
                }
            },
        }
    )

    def test_auth_params_include_redirect_url_and_state(self) -> None:
        params = self.backend.auth_params("test-state")

        self.assertEqual(params["redirect_url"], self.backend.get_redirect_uri())
        self.assertEqual(params["state"], "test-state")

    def test_login(self) -> None:
        self.do_login()

    def test_token_response_requires_nested_object_and_usable_token(self) -> None:
        for nested, code in (
            (None, "malformed_response"),
            ([], "malformed_response"),
            ("token", "malformed_response"),
            ({}, "missing_claim"),
            ({"access_token": None}, "missing_claim"),
            ({"access_token": ""}, "missing_claim"),
        ):
            response: dict[str, object] = {
                "meta": {"http_code": 200},
                "response": nested,
            }
            if nested is None:
                del response["response"]
            with (
                self.subTest(response=response),
                patch.object(self.backend, "validate_state", return_value="state"),
                patch.object(self.backend, "get_json", return_value=response),
                patch.object(self.backend, "user_data") as user_data,
                patch.object(self.strategy, "authenticate") as authenticate,
                self.assertRaises(AuthResponseError) as caught,
            ):
                self.backend.auth_complete()
            self.assertEqual(caught.exception.code, code)
            self.assertEqual(caught.exception.stage, "token_exchange")
            user_data.assert_not_called()
            authenticate.assert_not_called()

    def test_partial_pipeline(self) -> None:
        self.do_partial_pipeline()

    def test_malformed_metadata_is_rejected_before_token_or_profile_use(self) -> None:
        invalid_values: tuple[object, ...] = (None, "500", [], {}, False, 500.0)
        payloads: list[object] = [
            None,
            [],
            {"meta": None},
            {"meta": []},
            {"meta": "invalid"},
        ]
        payloads.extend({"meta": {"http_code": value}} for value in invalid_values)
        for payload in payloads:
            for stage in ("token_exchange", "user_info"):
                with (
                    self.subTest(payload=payload, stage=stage),
                    patch.object(self.backend, "get_json", return_value=payload),
                    self.assertRaises(AuthResponseError) as caught,
                ):
                    if stage == "token_exchange":
                        self.backend.request_access_token(self.backend.ACCESS_TOKEN_URL)
                    else:
                        self.backend.user_data("token")
                self.assertEqual(caught.exception.code, "malformed_response")
                self.assertEqual(caught.exception.stage, stage)


def _stub_json(payload):
    def fake_get_json(*_args, **_kwargs):
        return payload

    return fake_get_json


class UntappdProfileShapeTest(UntappdOAuth2Test):
    """A user-info response without the expected keys fails cleanly."""

    def test_missing_user_raises_response_error(self):
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.get_user_details({"meta": {"code": 200}})
        self.assertEqual(ctx.exception.claim, "user")
        self.assertEqual(ctx.exception.code, "missing_claim")

    def test_user_that_is_not_a_mapping_raises_response_error(self):
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.get_user_details({"user": "not-a-dict"})
        self.assertEqual(ctx.exception.claim, "user")
        self.assertEqual(ctx.exception.code, "missing_claim")

    def test_user_data_without_the_wrapper_raises_response_error(self):
        self.backend.get_json = _stub_json({"meta": {"code": 200}})
        with self.assertRaises(AuthResponseError) as ctx:
            self.backend.user_data("token")
        self.assertEqual(ctx.exception.code, "malformed_response")
        self.assertEqual(ctx.exception.stage, "user_info")

    def test_user_data_returns_the_inner_response(self):
        self.backend.get_json = _stub_json({"response": {"user": {"id": "1"}}})
        self.assertEqual(self.backend.user_data("token"), {"user": {"id": "1"}})
