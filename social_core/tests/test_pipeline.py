from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import Mock, patch
from uuid import uuid4

from social_core.backends.base import BaseAuth
from social_core.exceptions import AuthException
from social_core.pipeline.base import BasePipelineStep, PipelineStepProtocol
from social_core.pipeline.user import create_user, user_details
from social_core.pipeline.utils import (
    PARTIAL_PIPELINE_INITIATING_USER_ID,
    partial_load,
)
from social_core.storage import PartialMixin
from social_core.utils import PARTIAL_TOKEN_SESSION_NAME, partial_pipeline_result

from .actions.actions import BaseActionTest
from .models import TestPartial, TestStorage, TestUserSocialAuth, User
from .strategy import Redirect, TestStrategy

if TYPE_CHECKING:
    from social_core.storage import UserMixin


class PipelineResultTest(unittest.TestCase):
    def setUp(self) -> None:
        self.strategy = TestStrategy(TestStorage)
        self.backend: BaseAuth[object] = BaseAuth(self.strategy)

    def test_pipeline_returns_final_user_with_social_metadata(self) -> None:
        User.reset_cache()
        TestUserSocialAuth.reset_cache()
        self.addCleanup(User.reset_cache)
        self.addCleanup(TestUserSocialAuth.reset_cache)
        initial = User("initial")
        replacement = User("replacement")
        social = TestUserSocialAuth(replacement, "github", "1")
        for user in (initial, replacement):
            for is_new in (False, True):
                with self.subTest(replaced=user is replacement, is_new=is_new):
                    step = Mock(
                        return_value={"user": user, "social": social, "is_new": is_new}
                    )
                    with patch(
                        "social_core.backends.base.module_member", return_value=step
                    ):
                        result = self.backend.pipeline(["select_user"], user=initial)

                    self.assertIs(result, user)
                    self.assertIs(user.social_user, social)
                    self.assertIs(user.is_new, is_new)
                    self.assertIs(step.call_args.kwargs["user"], initial)

    def test_response_stops_pipeline(self) -> None:
        response = Redirect("/pause")
        step = Mock(return_value=response)
        with patch(
            "social_core.backends.base.module_member", return_value=step
        ) as load:
            result = self.backend.run_pipeline(["first", "second"])
        self.assertIs(result, response)
        load.assert_called_once_with("first")
        step.assert_called_once()

    def test_response_stops_disconnect_pipeline(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_DISCONNECT_PIPELINE": ["first", "second"]}
        )
        response = Redirect("/pause")
        step = Mock(return_value=response)
        with patch(
            "social_core.backends.base.module_member", return_value=step
        ) as load:
            result = self.backend.disconnect()
        self.assertIs(result, response)
        load.assert_called_once_with("first")
        step.assert_called_once()

    def test_dictionary_results_merge_and_falsy_results_continue(self) -> None:
        empty_results: tuple[object, ...] = (None, {}, False, 0, "")
        for empty_result in empty_results:
            with self.subTest(empty_result=empty_result):
                first = Mock(return_value={"value": "updated", "added": True})
                second = Mock(return_value=empty_result)
                third = Mock(return_value={"done": True})
                with patch(
                    "social_core.backends.base.module_member",
                    side_effect=[first, second, third],
                ):
                    result = self.backend.run_pipeline(
                        ["first", "second", "third"], value="initial"
                    )
                self.assertIsInstance(result, dict)
                assert isinstance(result, dict)
                self.assertEqual(result["value"], "updated")
                self.assertTrue(result["added"])
                self.assertTrue(result["done"])
                self.assertEqual(second.call_args.kwargs["value"], "updated")
                third.assert_called_once()


class IntegrityError(Exception):
    pass


class UnknownError(Exception):
    pass


class IntegrityErrorUserSocialAuth(TestUserSocialAuth):
    @classmethod
    def create_social_auth(cls, user, uid, provider, id_key=""):
        raise IntegrityError

    @classmethod
    def get_social_auth(cls, provider, uid, id_key=None):
        social = super().get_social_auth(provider, uid, id_key=id_key)
        if social is not None:
            return social
        if User.cache:
            user = next(iter(User.cache.values()))
            return IntegrityErrorUserSocialAuth(
                user, provider, uid, id_key=id_key or ""
            )
        return None


class IntegrityErrorStorage(TestStorage):
    user: type[UserMixin] = IntegrityErrorUserSocialAuth

    @classmethod
    def is_integrity_error(cls, exception):
        """Check if given exception flags an integrity error in the DB"""
        return isinstance(exception, IntegrityError)


class UnknownErrorUserSocialAuth(TestUserSocialAuth):
    @classmethod
    def create_social_auth(cls, user, uid, provider, id_key=""):
        raise UnknownError


class UnknownErrorStorage(IntegrityErrorStorage):
    user: type[UserMixin] = UnknownErrorUserSocialAuth


class IntegrityErrorOnLoginTest(BaseActionTest):
    def setUp(self) -> None:
        self.strategy = TestStrategy(IntegrityErrorStorage)
        super().setUp()

    def test_integrity_error(self) -> None:
        self.do_login()


class UnknownErrorOnLoginTest(BaseActionTest):
    def setUp(self) -> None:
        self.strategy = TestStrategy(UnknownErrorStorage)
        super().setUp()

    def test_unknown_error(self) -> None:
        with self.assertRaises(UnknownError):
            self.do_login()


class EmailAsUsernameTest(BaseActionTest):
    expected_username = "foo@bar.com"

    def test_email_as_username(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_USERNAME_IS_FULL_EMAIL": True})
        self.do_login()


class RandomUsernameTest(BaseActionTest):
    user_data_body = json.dumps(
        {
            "id": 1,
            "avatar_url": "https://github.com/images/error/foobar_happy.gif",
            "gravatar_id": "somehexcode",
            "url": "https://api.github.com/users/foobar",
            "name": "monalisa foobar",
            "company": "GitHub",
            "blog": "https://github.com/blog",
            "location": "San Francisco",
            "email": "foo@bar.com",
            "hireable": False,
            "bio": "There once was...",
            "public_repos": 2,
            "public_gists": 1,
            "followers": 20,
            "following": 0,
            "html_url": "https://github.com/foobar",
            "created_at": "2008-01-14T04:33:35Z",
            "type": "User",
            "total_private_repos": 100,
            "owned_private_repos": 100,
            "private_gists": 81,
            "disk_usage": 10000,
            "collaborators": 8,
            "plan": {
                "name": "Medium",
                "space": 400,
                "collaborators": 10,
                "private_repos": 20,
            },
        }
    )

    def test_random_username(self) -> None:
        self.do_login(after_complete_checks=False)


class SluggedUsernameTest(BaseActionTest):
    expected_username = "foo-bar"
    user_data_body = json.dumps(
        {
            "login": "Foo Bar",
            "id": 1,
            "avatar_url": "https://github.com/images/error/foobar_happy.gif",
            "gravatar_id": "somehexcode",
            "url": "https://api.github.com/users/foobar",
            "name": "monalisa foobar",
            "company": "GitHub",
            "blog": "https://github.com/blog",
            "location": "San Francisco",
            "email": "foo@bar.com",
            "hireable": False,
            "bio": "There once was...",
            "public_repos": 2,
            "public_gists": 1,
            "followers": 20,
            "following": 0,
            "html_url": "https://github.com/foobar",
            "created_at": "2008-01-14T04:33:35Z",
            "type": "User",
            "total_private_repos": 100,
            "owned_private_repos": 100,
            "private_gists": 81,
            "disk_usage": 10000,
            "collaborators": 8,
            "plan": {
                "name": "Medium",
                "space": 400,
                "collaborators": 10,
                "private_repos": 20,
            },
        }
    )

    def test_random_username(self) -> None:
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_CLEAN_USERNAMES": False,
                "SOCIAL_AUTH_SLUGIFY_USERNAMES": True,
            }
        )
        self.do_login()


class RepeatedUsernameTest(BaseActionTest):
    def test_random_username(self) -> None:
        User(username="foobar")
        self.do_login(after_complete_checks=False)
        self.assertTrue(self.strategy.session_get("username").startswith("foobar"))


class AssociateByEmailTest(BaseActionTest):
    def test_multiple_accounts_with_same_email(self) -> None:
        user = User(username="foobar1")
        user.email = "foo@bar.com"
        self.do_login(after_complete_checks=False)
        self.assertTrue(self.strategy.session_get("username").startswith("foobar"))


class MultipleAccountsWithSameEmailTest(BaseActionTest):
    def test_multiple_accounts_with_same_email(self) -> None:
        user1 = User(username="foobar1")
        user2 = User(username="foobar2")
        user1.email = "foo@bar.com"
        user2.email = "foo@bar.com"
        with self.assertRaises(AuthException):
            self.do_login(after_complete_checks=False)


class PartialExpiryTest(unittest.TestCase):
    def setUp(self) -> None:
        TestPartial.reset_cache()
        self.addCleanup(TestPartial.reset_cache)

        class ExpiringStrategy(TestStrategy):
            EXPIRE_PARTIAL_PIPELINES_ON_LOAD = True

        self.strategy = ExpiringStrategy(TestStorage)

    @staticmethod
    def make_partial(age: timedelta, *, backend: str = "facebook") -> TestPartial:
        partial = TestPartial.prepare(backend, 0, {"args": [], "kwargs": {}})
        partial.timestamp = datetime.now(UTC) - age
        partial.kwargs["partial_pipeline_timestamp"] = int(
            partial.timestamp.timestamp()
        )
        partial.save()
        return partial

    def test_core_strategy_expires_partials_by_default(self) -> None:
        partial = self.make_partial(timedelta(days=8))
        self.assertIsNone(TestStrategy(TestStorage).partial_load(partial.token))
        self.assertIsNone(TestPartial.load(partial.token))

    def test_storage_without_expiry_hook_fails_closed(self) -> None:
        partial = self.make_partial(timedelta(days=8))
        with patch.object(TestPartial, "is_expired", None):
            self.assertIsNone(self.strategy.partial_load(partial.token))
        self.assertIsNone(TestPartial.load(partial.token))

    def test_explicitly_disabled_expiry(self) -> None:
        partial = self.make_partial(timedelta(days=8))
        self.strategy.set_settings(
            {"SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD": 0}
        )
        self.assertIs(self.strategy.partial_load(partial.token), partial)

    def test_rehalt_keeps_original_creation_time(self) -> None:
        partial = self.make_partial(timedelta(0))
        partial.kwargs["partial_pipeline_timestamp"] -= 8 * 24 * 60 * 60
        rehalted = TestPartial.store(
            TestPartial.prepare(
                "facebook",
                1,
                {"args": [], "kwargs": partial.kwargs.copy()},
            )
        )
        self.assertEqual(
            rehalted.kwargs["partial_pipeline_timestamp"],
            partial.kwargs["partial_pipeline_timestamp"],
        )
        self.assertIsNone(self.strategy.partial_load(rehalted.token))

    def test_session_owned_expired_partial_is_destroyed_once(self) -> None:
        partial = self.make_partial(timedelta(days=8))
        self.strategy.session_set(PARTIAL_TOKEN_SESSION_NAME, partial.token)

        result = partial_pipeline_result(BaseAuth(self.strategy))

        self.assertIsNone(result.partial)
        self.assertIsNone(TestPartial.load(partial.token))
        self.assertIsNone(self.strategy.session_get(PARTIAL_TOKEN_SESSION_NAME))

    def test_saved_backend_setting_takes_precedence(self) -> None:
        partial = self.make_partial(timedelta(seconds=90))
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD": 60,
                "SOCIAL_AUTH_FACEBOOK_PARTIAL_PIPELINE_EXPIRED_THRESHOLD": 120,
            }
        )
        self.assertIs(self.strategy.partial_load(partial.token), partial)

        self.strategy.set_settings(
            {"SOCIAL_AUTH_FACEBOOK_PARTIAL_PIPELINE_EXPIRED_THRESHOLD": 30}
        )
        self.assertIsNone(self.strategy.partial_load(partial.token))

    def test_disabled_expiry_and_missing_timestamp(self) -> None:
        partial = self.make_partial(timedelta(days=30))
        self.strategy.set_settings(
            {"SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD": None}
        )
        self.assertIs(self.strategy.partial_load(partial.token), partial)

        self.strategy.set_settings(
            {"SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD": 60}
        )
        partial.timestamp = None
        partial.kwargs.pop("partial_pipeline_timestamp")
        self.assertIsNone(self.strategy.partial_load(partial.token))

    def test_partial_expiry_rejects_missing_serialized_timestamp(self) -> None:
        partial = self.make_partial(timedelta(0))
        partial.kwargs.pop("partial_pipeline_timestamp")
        self.assertTrue(PartialMixin.is_expired(partial, 60))


class PartialAssociationBindingTest(unittest.TestCase):
    def setUp(self) -> None:
        TestPartial.reset_cache()
        TestUserSocialAuth.reset_cache()
        self.addCleanup(TestPartial.reset_cache)
        self.addCleanup(TestUserSocialAuth.reset_cache)

    def test_disconnected_association_cannot_resume(self) -> None:
        owner = User("owner")
        TestUserSocialAuth(owner, "github", "external-id")
        partial = TestPartial.prepare(
            "github",
            0,
            {
                "args": [],
                "kwargs": {"social": {"provider": "github", "uid": "external-id"}},
                PARTIAL_PIPELINE_INITIATING_USER_ID: str(owner.id),
            },
        )
        partial.save()
        TestUserSocialAuth.reset_cache()

        self.assertIsNone(partial_load(TestStrategy(TestStorage), partial.token))

    def test_saved_user_must_match_current_association_owner(self) -> None:
        saved_user = User("saved")
        current_owner = User("current")
        TestUserSocialAuth(current_owner, "github", "external-id")
        partial = TestPartial.prepare(
            "github",
            0,
            {
                "args": [],
                "kwargs": {
                    "social": {"provider": "github", "uid": "external-id"},
                    "user": saved_user.id,
                },
                PARTIAL_PIPELINE_INITIATING_USER_ID: str(current_owner.id),
            },
        )
        partial.save()

        self.assertIsNone(partial_load(TestStrategy(TestStorage), partial.token))

    def test_saved_user_matching_current_association_can_resume(self) -> None:
        owner = User("owner")
        social = TestUserSocialAuth(owner, "github", "external-id")
        partial = TestPartial.prepare(
            "github",
            0,
            {
                "args": [],
                "kwargs": {
                    "social": {"provider": "github", "uid": "external-id"},
                    "user": owner.id,
                },
                PARTIAL_PIPELINE_INITIATING_USER_ID: str(owner.id),
            },
        )
        partial.save()

        self.assertIs(partial_load(TestStrategy(TestStorage), partial.token), partial)
        self.assertIs(partial.kwargs["user"], owner)
        self.assertIs(partial.kwargs["social"], social)

    def test_uuid_owner_rebind_is_rejected_before_user_restoration(self) -> None:
        original = User("original")
        replacement = User("replacement")
        cast(Any, original).id = uuid4()
        cast(Any, replacement).id = uuid4()
        social = TestUserSocialAuth(original, "github", "external-id")
        partial = TestPartial.prepare(
            "github",
            0,
            {
                "args": [],
                "kwargs": {"social": {"provider": "github", "uid": "external-id"}},
                PARTIAL_PIPELINE_INITIATING_USER_ID: str(original.id),
            },
        )
        partial.save()
        social.user = replacement

        self.assertIsNone(partial_load(TestStrategy(TestStorage), partial.token))


class UserPersistsInPartialPipeline(BaseActionTest):
    def test_user_persists_in_partial_pipeline_kwargs(self) -> None:
        user = User(username="foobar1")
        user.email = "foo@bar.com"

        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_PIPELINE": (
                    "social_core.pipeline.social_auth.social_details",
                    "social_core.pipeline.social_auth.social_uid",
                    "social_core.pipeline.social_auth.associate_by_email",
                    "social_core.tests.pipeline.set_user_from_kwargs",
                )
            }
        )

        self.do_login(after_complete_checks=False)

        # Handle the partial pipeline
        self.strategy.session_set("attribute", "testing")
        token = self.strategy.session_pop(PARTIAL_TOKEN_SESSION_NAME)
        partial = cast("PartialMixin", self.strategy.partial_load(token))
        self.assertIsNotNone(partial)
        self.backend.continue_pipeline(partial)

    def test_user_persists_in_partial_pipeline(self) -> None:
        user = User(username="foobar1")
        user.email = "foo@bar.com"

        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_PIPELINE": (
                    "social_core.pipeline.social_auth.social_details",
                    "social_core.pipeline.social_auth.social_uid",
                    "social_core.pipeline.social_auth.associate_by_email",
                    "social_core.tests.pipeline.set_user_from_args",
                )
            }
        )

        self.do_login(after_complete_checks=False)

        # Handle the partial pipeline
        self.strategy.session_set("attribute", "testing")
        token = self.strategy.session_pop(PARTIAL_TOKEN_SESSION_NAME)
        partial = cast("PartialMixin", self.strategy.partial_load(token))
        self.assertIsNotNone(partial)
        self.backend.continue_pipeline(partial)


class UserCreationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.strategy = TestStrategy(TestStorage)
        self.backend: BaseAuth[object] = BaseAuth(self.strategy)
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_USER_FIELDS": [
                    "username",
                    "email",
                    "fullname",
                    "first_name",
                    "last_name",
                ]
            }
        )

    def test_unavailable_names_use_model_defaults(self) -> None:
        def model_create_user(
            username,
            email,
            fullname="Default Full",
            first_name="Default",
            last_name="Full",
        ):
            self.assertIsNotNone(fullname)
            self.assertIsNotNone(first_name)
            self.assertIsNotNone(last_name)
            return (username, email, fullname, first_name, last_name)

        for names in ({}, {"fullname": None, "first_name": None, "last_name": None}):
            with (
                self.subTest(names=names),
                patch.object(
                    self.strategy, "create_user", side_effect=model_create_user
                ) as create,
            ):
                result = create_user(
                    self.strategy,
                    {"username": "ada", "email": None, **names},
                    self.backend,
                )
                create.assert_called_once_with(username="ada", email=None)
                self.assertEqual(
                    result,
                    {
                        "is_new": True,
                        "user": ("ada", None, "Default Full", "Default", "Full"),
                    },
                )

    def test_supplied_names_and_overrides_are_preserved(self) -> None:
        with patch.object(self.strategy, "create_user") as create:
            create_user(
                self.strategy,
                {
                    "username": "ada",
                    "fullname": "Ada Lovelace",
                    "first_name": "Ada",
                    "last_name": "Lovelace",
                },
                self.backend,
                first_name="",
                last_name=None,
            )
            create.assert_called_once_with(
                username="ada", email=None, fullname="Ada Lovelace", first_name=""
            )

    def test_name_only_registration_uses_model_defaults(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_USER_FIELDS": ["fullname", "first_name", "last_name"]}
        )
        for details in ({}, {"fullname": None, "first_name": None, "last_name": None}):
            with (
                self.subTest(details=details),
                patch.object(self.strategy, "create_user") as create,
            ):
                result = create_user(self.strategy, details, self.backend)
                create.assert_called_once_with()
                self.assertEqual(result, {"is_new": True, "user": create.return_value})

    def test_no_configured_fields_skips_creation(self) -> None:
        self.strategy.set_settings({"SOCIAL_AUTH_USER_FIELDS": []})
        with patch.object(self.strategy, "create_user") as create:
            self.assertIsNone(create_user(self.strategy, {}, self.backend))
            create.assert_not_called()


class TestUserDetails(BaseActionTest):
    def test_user_details_reports_only_assigned_fields(self) -> None:
        self.strategy.set_settings({})
        user = User(username="foobar")
        with patch.object(TestStorage.user, "changed_fields") as changed_fields:
            user_details(
                self.strategy,
                {"first_name": "Test", "username": "ignored", "email": None},
                None,
                user,
            )

        changed_fields.assert_called_once_with(user, {"first_name"})

    def test_changed_fields_keeps_legacy_storage_contract(self) -> None:
        user = User(username="foobar")
        with patch.object(TestStorage.user, "changed") as changed:
            TestStorage.user.changed_fields(user, {"first_name"})

        changed.assert_called_once_with(user)

    def test_user_details(self) -> None:
        self.strategy.set_settings({})
        details = {"first_name": "Test"}
        user = User(username="foobar")
        backend = None
        user_details(self.strategy, details, backend, user)
        self.assertEqual(user.first_name, "Test")

        # Also test mutation
        details = {"first_name": "Test2"}
        user_details(self.strategy, details, backend, user)
        self.assertEqual(user.first_name, "Test2")

    def test_user_details_(self) -> None:
        self.strategy.set_settings(
            {"SOCIAL_AUTH_IMMUTABLE_USER_FIELDS": ("first_name",)}
        )
        details = {"first_name": "Test"}
        user = User(username="foobar")
        backend = None
        user_details(self.strategy, details, backend, user)
        self.assertEqual(user.first_name, "Test")

        # Also test mutation does not change field
        details = {"first_name": "Test2"}
        user_details(self.strategy, details, backend, user)
        self.assertEqual(user.first_name, "Test")

    def test_user_details_ignores_private_attributes(self) -> None:
        user = User(username="foobar")
        user_id = user.id
        planted = {"id": user_id + 1, "username": "admin", "password": "planted"}
        for settings in (
            {},
            {"SOCIAL_AUTH_NO_DEFAULT_PROTECTED_USER_FIELDS": True},
            {"SOCIAL_AUTH_USER_FIELD_MAPPING": {"state": "__dict__"}},
        ):
            self.strategy.set_settings(settings)
            for details in (
                {"__dict__": planted},
                {"state": planted},
                {"__class__": str},
                {"_is_active": False},
            ):
                with (
                    self.subTest(settings=settings, details=details),
                    patch.object(self.strategy.storage.user, "changed") as changed,
                ):
                    user_details(self.strategy, details, None, user)
                    changed.assert_not_called()
                    self.assertIsInstance(user, User)
                    self.assertEqual(user.id, user_id)
                    self.assertEqual(user.username, "foobar")
                    self.assertIsNone(user.password)
                    self.assertTrue(user.is_active)

    def test_user_details_protects_active(self) -> None:
        class DisabledUser(User):
            active = False

        user = DisabledUser(username="foobar")
        user_details(self.strategy, {"active": True}, None, user)
        self.assertFalse(user.active)
        self.strategy.set_settings(
            {"SOCIAL_AUTH_NO_DEFAULT_PROTECTED_USER_FIELDS": True}
        )
        user_details(self.strategy, {"active": True}, None, user)
        self.assertTrue(user.active)

    def test_user_details_protects_authentication_flag(self) -> None:
        class LocalUser(User):
            is_authenticated = False

        user = LocalUser(username="foobar")
        user_details(self.strategy, {"is_authenticated": True}, None, user)
        self.assertFalse(user.is_authenticated)

    def test_user_details_protects_local_verification_and_creation(self) -> None:
        class LocalUser(User):
            verified = False
            email_verified = False
            created_at = "local-timestamp"

        user = LocalUser(username="foobar")
        user_details(
            self.strategy,
            {
                "verified": True,
                "email_verified": True,
                "created_at": "provider-timestamp",
            },
            None,
            user,
        )
        self.assertFalse(user.verified)
        self.assertFalse(user.email_verified)
        self.assertEqual(user.created_at, "local-timestamp")

    def test_user_details_protects_local_confirmed_email(self) -> None:
        # MediaWiki supplies the provider confirmation flag as
        # "confirmed_email"; without protection, a provider profile whose
        # email differs from the local one would silently rewrite the local
        # confirmation flag (issue #2308).
        class LocalUser(User):
            confirmed_email = True

        user = LocalUser(username="foobar", email="local@example.com")
        user_details(
            self.strategy,
            {
                "email": "provider@example.com",
                "confirmed_email": False,
            },
            None,
            user,
        )
        self.assertTrue(user.confirmed_email)
        self.assertEqual(user.email, "local@example.com")


class TestLowerCaseEmailOverride(BaseActionTest):
    user_data_body = json.dumps(
        {
            "login": "foobar",
            "id": 1,
            "avatar_url": "https://github.com/images/error/foobar_happy.gif",
            "gravatar_id": "somehexcode",
            "url": "https://api.github.com/users/foobar",
            "name": "monalisa foobar",
            "company": "GitHub",
            "blog": "https://github.com/blog",
            "location": "San Francisco",
            "email": "Foo@bar.com",
            "hireable": False,
            "bio": "There once was...",
            "public_repos": 2,
            "public_gists": 1,
            "followers": 20,
            "following": 0,
            "html_url": "https://github.com/foobar",
            "created_at": "2008-01-14T04:33:35Z",
            "type": "User",
            "total_private_repos": 100,
            "owned_private_repos": 100,
            "private_gists": 81,
            "disk_usage": 10000,
            "collaborators": 8,
            "plan": {
                "name": "Medium",
                "space": 400,
                "collaborators": 10,
                "private_repos": 20,
            },
        }
    )

    def test_lowercase_email(self) -> None:
        self.strategy.set_settings(
            {
                "SOCIAL_AUTH_FORCE_EMAIL_LOWERCASE": True,
            }
        )
        self.do_login(after_complete_checks=False)
        self.assertEqual(self.strategy.session_get("email"), "foo@bar.com")


class ClassBasedPipelineStepTest(unittest.TestCase):
    """Verify class-based pipeline step dispatch and backwards compatibility."""

    def setUp(self) -> None:
        User.reset_cache()
        TestUserSocialAuth.reset_cache()
        self.addCleanup(User.reset_cache)
        self.addCleanup(TestUserSocialAuth.reset_cache)
        self.strategy = TestStrategy(TestStorage)
        self.backend: BaseAuth[object] = BaseAuth(self.strategy)

    def test_authentication_step_merges_dict_and_mixes_with_functions(self) -> None:
        """Verify CBPS receives full context and merges outputs with function steps.

        Ensures existing function-based steps can seamlessly coexist with
        class-based steps in the same pipeline without changing data flow.
        """
        observed: dict[str, Any] = {}

        class CaptureStep(BasePipelineStep):
            def run_authenticate(self) -> dict[str, Any]:
                observed["strategy"] = self.strategy
                observed["backend"] = self.backend
                observed["user"] = self.user
                observed["response"] = self.response
                observed["details"] = self.details
                observed["pipeline_index"] = self.pipeline_index
                observed["extra_kwargs"] = self.extra_kwargs
                return {"captured": True, "role": "admin"}

        def follow_up_step(**kwargs: Any) -> dict[str, Any]:
            observed["follow_up_role"] = kwargs.get("role")
            return {"finished": True}

        user = User("alice")
        with patch(
            "social_core.backends.base.module_member",
            side_effect=[CaptureStep, follow_up_step],
        ):
            result = self.backend.run_pipeline(
                ["capture_step", "follow_up"],
                user=user,
                response={"id": "42"},
                details={"email": "alice@example.com"},
                custom_key="custom_val",
            )

        self.assertIsInstance(result, dict)
        assert isinstance(result, dict)
        self.assertTrue(result["captured"])
        self.assertTrue(result["finished"])
        self.assertIs(observed["strategy"], self.strategy)
        self.assertIs(observed["backend"], self.backend)
        self.assertIs(observed["user"], user)
        self.assertEqual(observed["response"], {"id": "42"})
        self.assertEqual(observed["details"], {"email": "alice@example.com"})
        self.assertEqual(observed["pipeline_index"], 0)
        self.assertEqual(observed["extra_kwargs"]["custom_key"], "custom_val")
        self.assertEqual(observed["follow_up_role"], "admin")

    def test_falsy_return_continues_and_response_halts_authentication(self) -> None:
        """Verify None/falsy CBPS outputs continue while responses halt execution.

        Ensures CBPS return semantics match function-based steps so redirects or
        HTTP responses stop subsequent steps from running.
        """

        class NoOpStep(BasePipelineStep):
            def run_authenticate(self) -> None:
                return None

        class HaltStep(BasePipelineStep):
            def run_authenticate(self) -> Redirect:
                return Redirect("/halt")

        never_called = Mock()
        with patch(
            "social_core.backends.base.module_member",
            side_effect=[NoOpStep, HaltStep, never_called],
        ):
            result = self.backend.pipeline(["noop", "halt", "after"])

        self.assertIsInstance(result, Redirect)
        assert isinstance(result, Redirect)
        self.assertEqual(result.url, "/halt")
        never_called.assert_not_called()

    def test_dual_entrypoint_dispatches_authenticate_and_disconnect(self) -> None:
        """Verify a single CBPS class dispatches to run_authenticate vs run_disconnect.

        Ensures pipeline_type drives entrypoint selection so shared logic can
        live in one class across both authentication and disconnect pipelines.
        """
        calls: list[str] = []

        class DualStep(BasePipelineStep):
            def run_authenticate(self) -> dict[str, Any]:
                calls.append("authenticate")
                return {"user": self.user}

            def run_disconnect(self) -> dict[str, Any]:
                calls.append("disconnect")
                return {"disconnected": True}

        user = User("bob")
        self.strategy.set_settings({"SOCIAL_AUTH_DISCONNECT_PIPELINE": ["dual_step"]})

        with patch("social_core.backends.base.module_member", return_value=DualStep):
            auth_result = self.backend.pipeline(["dual_step"], user=user)
            disconnect_result = self.backend.disconnect(user=user)

        self.assertIs(auth_result, user)
        self.assertIsInstance(disconnect_result, dict)
        assert isinstance(disconnect_result, dict)
        self.assertTrue(disconnect_result["disconnected"])
        self.assertEqual(calls, ["authenticate", "disconnect"])

    def test_disconnect_non_dict_response_halts_pipeline(self) -> None:
        """Verify non-dict responses from run_disconnect halt the disconnect pipeline.

        Ensures disconnect confirmation or redirect flows stop remaining steps
        just like function-based disconnect steps.
        """

        class HaltDisconnectStep(BasePipelineStep):
            def run_disconnect(self) -> Redirect:
                return Redirect("/confirm-disconnect")

        never_called = Mock()
        self.strategy.set_settings(
            {"SOCIAL_AUTH_DISCONNECT_PIPELINE": ["halt_step", "after"]}
        )
        with patch(
            "social_core.backends.base.module_member",
            side_effect=[HaltDisconnectStep, never_called],
        ):
            result = self.backend.disconnect()

        self.assertIsInstance(result, Redirect)
        assert isinstance(result, Redirect)
        self.assertEqual(result.url, "/confirm-disconnect")
        never_called.assert_not_called()

    def test_unimplemented_entrypoints_raise_not_implemented_error(self) -> None:
        """Verify unimplemented run_authenticate/run_disconnect raise NotImplementedError.

        Ensures misconfigured steps wired into a pipeline whose entrypoint they
        do not implement fail loudly instead of silently no-oping.
        """

        class IncompleteStep(BasePipelineStep):
            pass

        self.strategy.set_settings({"SOCIAL_AUTH_DISCONNECT_PIPELINE": ["incomplete"]})
        with patch(
            "social_core.backends.base.module_member", return_value=IncompleteStep
        ):
            with self.assertRaises(NotImplementedError):
                self.backend.pipeline(["incomplete"])
            with self.assertRaises(NotImplementedError):
                self.backend.disconnect()

    def test_non_subclass_callable_with_run_authenticate_uses_call(self) -> None:
        """Verify callable classes not inheriting BasePipelineStep still use __call__.

        Ensures explicit inheritance is required for CBPS dispatch so existing
        callable classes with helper methods remain backwards compatible.
        """
        calls: list[str] = []

        class CallableWithHelper:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                calls.append("call")

            def run_authenticate(self) -> dict[str, Any]:
                calls.append("run_authenticate")
                return {}

        with patch(
            "social_core.backends.base.module_member", return_value=CallableWithHelper
        ):
            self.backend.run_pipeline(["callable_class"])

        self.assertEqual(calls, ["call"])

    def test_protocol_and_repr(self) -> None:
        """Verify PipelineStepProtocol runtime matching and BasePipelineStep.__repr__.

        Ensures structural typing works for static/runtime checks and __repr__
        provides safe, readable context even when backend or user is omitted.
        """

        class SampleStep(BasePipelineStep):
            def run_authenticate(self) -> None:
                return None

        user = User("carol")
        step_instance = SampleStep(
            strategy=self.strategy, backend=self.backend, user=user
        )
        self.assertIsInstance(step_instance, PipelineStepProtocol)
        self.assertEqual(
            repr(step_instance),
            f"<SampleStep backend={self.backend.name} user={user.id}>",
        )
        empty_step = SampleStep()
        self.assertEqual(
            repr(empty_step), "<SampleStep backend=unknown user=anonymous>"
        )
