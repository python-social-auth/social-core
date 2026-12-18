import json
from urllib.parse import urlsplit

import responses
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

from social_core.backends.suse import OpenSUSEOpenIdConnect
from social_core.exceptions import AuthConfigurationError, AuthResponseError
from social_core.tests.exception_helpers import assert_auth_error
from social_core.tests.strategy import Redirect
from social_core.utils import parse_qs

from .open_id_connect import OpenIdConnectTest


class OpenSUSEOpenIdConnectTest(OpenIdConnectTest[OpenSUSEOpenIdConnect[Redirect]]):
    backend_path = "social_core.backends.suse.OpenSUSEOpenIdConnect"
    endpoint = "https://id.suse.com/application/o/test-app"
    issuer = f"{endpoint}/"
    authorization_endpoint = "https://id.suse.com/application/o/authorize/"
    user_data_url = "https://id.suse.com/application/o/userinfo/"
    openid_config_body = json.dumps(
        {
            "issuer": issuer,
            "authorization_endpoint": authorization_endpoint,
            "token_endpoint": "https://id.suse.com/application/o/token/",
            "userinfo_endpoint": user_data_url,
            "jwks_uri": f"{endpoint}/jwks/",
            "id_token_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_post",
                "client_secret_basic",
            ],
        }
    )
    expected_username = "geeko"
    user_data_body = json.dumps(
        {"sub": "1234", "preferred_username": expected_username}
    )

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.signing_key = {
            **json.loads(ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP256R1()))),
            "alg": "ES256",
            "kid": "testkey",
        }

    def extra_settings(self) -> dict[str, str | list[str]]:
        return {
            **super().extra_settings(),
            "SOCIAL_AUTH_OPENSUSE_OIDC_OIDC_ENDPOINT": f"{self.endpoint}/",
        }

    def test_application_discovery_and_authorization_redirect(self) -> None:
        self.assertEqual(
            self.backend.oidc_config_url(),
            f"{self.endpoint}/.well-known/openid-configuration",
        )
        redirect = urlsplit(self.backend.auth_url())
        self.assertEqual(
            redirect._replace(query="").geturl(), self.authorization_endpoint
        )
        params = parse_qs(redirect.query)
        self.assertEqual(params["client_id"], self.client_key)
        self.assertEqual(set(params["scope"].split()), {"openid", "profile", "email"})

    def test_association_uses_oidc_subject(self) -> None:
        social = self.do_login().social[0]
        self.assertEqual(social.provider, "opensuse-oidc")
        self.assertEqual(social.uid, "1234")
        self.assertEqual(social.id_key, "sub")

    def test_mismatched_userinfo_subject(self) -> None:
        self.user_data_body = json.dumps({"sub": "different-subject"})
        with assert_auth_error(self, AuthResponseError, "invalid_claim") as caught:
            self.do_login()
        self.assertEqual(caught.exception.stage, "user_info")
        self.assertEqual(caught.exception.claim, "sub")
        self.assertEqual(
            caught.exception.context["reason"], "userinfo_subject_mismatch"
        )

    def test_required_settings(self) -> None:
        for setting in ("OIDC_ENDPOINT", "KEY", "SECRET"):
            with self.subTest(setting=setting):
                name = f"SOCIAL_AUTH_OPENSUSE_OIDC_{setting}"
                previous = self.strategy.get_setting(name)
                self.strategy.set_settings({name: ""})
                try:
                    with assert_auth_error(
                        self, AuthConfigurationError, "missing_setting"
                    ) as caught:
                        self.backend.auth_url()
                    self.assertEqual(caught.exception.parameter, setting)
                finally:
                    self.strategy.set_settings({name: previous})

    def test_invalid_discovery_endpoint(self) -> None:
        for endpoint in (
            "https://",
            "https:///application/o/test-app",
            "http://id.suse.com/application/o/test-app",
            "https://[malformed/application/o/test-app",
            42,
        ):
            with self.subTest(endpoint=endpoint):
                self.strategy.set_settings(
                    {"SOCIAL_AUTH_OPENSUSE_OIDC_OIDC_ENDPOINT": endpoint}
                )
                with assert_auth_error(
                    self, AuthConfigurationError, "invalid_setting"
                ) as caught:
                    self.backend.auth_url()
                self.assertEqual(caught.exception.parameter, "OIDC_ENDPOINT")
                self.assertFalse(responses.calls)
