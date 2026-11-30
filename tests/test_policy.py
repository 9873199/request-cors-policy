from __future__ import annotations

import asyncio
from http import HTTPStatus

from django.test import TestCase

from corsheaders.middleware import (
    ACCESS_CONTROL_ALLOW_CREDENTIALS,
    ACCESS_CONTROL_ALLOW_HEADERS,
    ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK,
)
from corsheaders.policy import CorsPolicy, CorsRequest


class CorsPolicyTests(TestCase):
    def test_policy_receives_parsed_headers_and_filters_response(self):
        seen = []

        def policy(context):
            seen.append(context)
            return CorsPolicy(
                methods=["GET"],
                headers=["x-one", "x-two"],
                allow_credentials=False,
                allow_private_network=False,
            )

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "POST", "OPTIONS"],
            CORS_ALLOW_HEADERS=["content-type", "x-one", "x-two"],
            CORS_REQUEST_POLICY=policy,
        ):
            resp = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GET",
                    "access-control-request-headers": "X-Two, x-one, X-ONE",
                },
            )

        assert resp.status_code == HTTPStatus.OK
        assert resp[ACCESS_CONTROL_ALLOW_ORIGIN] == "https://allowed.test"
        assert resp[ACCESS_CONTROL_ALLOW_METHODS] == "GET"
        assert resp[ACCESS_CONTROL_ALLOW_HEADERS] == "x-one, x-two"
        context = seen[0]
        assert isinstance(context, CorsRequest)
        assert context.origin == "https://allowed.test"
        assert context.method == "GET"
        assert context.headers == frozenset({"x-one", "x-two"})
        assert context.private_network is False
        assert context.request is not None

    def test_policy_receives_empty_header_set(self):
        seen = []

        def policy(context):
            seen.append(context)
            return CorsPolicy(methods=["GET"], headers=[])

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "OPTIONS"],
            CORS_ALLOW_HEADERS=["content-type"],
            CORS_REQUEST_POLICY=policy,
        ):
            resp = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GET",
                    "access-control-request-headers": "",
                },
            )

        assert resp.status_code == HTTPStatus.OK
        assert resp[ACCESS_CONTROL_ALLOW_ORIGIN] == "https://allowed.test"
        assert seen[0].headers == frozenset()
        assert not resp.get(ACCESS_CONTROL_ALLOW_HEADERS)

    def test_preflight_requires_every_requested_header(self):
        def policy(context):
            return CorsPolicy(methods=["GET"], headers=["x-one"])

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "OPTIONS"],
            CORS_ALLOW_HEADERS=["x-one", "x-two"],
            CORS_REQUEST_POLICY=policy,
        ):
            resp = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GET",
                    "access-control-request-headers": "x-one, x-two",
                },
            )

        assert resp.status_code == HTTPStatus.OK
        assert ACCESS_CONTROL_ALLOW_ORIGIN not in resp
        assert ACCESS_CONTROL_ALLOW_METHODS not in resp
        assert ACCESS_CONTROL_ALLOW_HEADERS not in resp
        assert "origin" in resp["vary"].lower()

    def test_preflight_requires_requested_method(self):
        def policy(context):
            return CorsPolicy(methods=["GET"], headers=["x-one"])

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "DELETE", "OPTIONS"],
            CORS_ALLOW_HEADERS=["x-one"],
            CORS_REQUEST_POLICY=policy,
        ):
            resp = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "DELETE",
                },
            )

        assert resp.status_code == HTTPStatus.OK
        assert ACCESS_CONTROL_ALLOW_ORIGIN not in resp
        assert ACCESS_CONTROL_ALLOW_METHODS not in resp

    def test_policy_cannot_expand_static_configuration(self):
        def policy(context):
            return CorsPolicy(
                methods=["GET", "POST", "OPTIONS"],
                headers=["content-type", "x-extra"],
                allow_credentials=True,
                allow_private_network=True,
            )

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "OPTIONS"],
            CORS_ALLOW_HEADERS=["content-type"],
            CORS_ALLOW_CREDENTIALS=False,
            CORS_ALLOW_PRIVATE_NETWORK=False,
            CORS_REQUEST_POLICY=policy,
        ):
            allowed = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GET",
                    "access-control-request-headers": "content-type",
                    "access-control-request-private-network": "true",
                },
            )
            over_method = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "POST",
                },
            )
            over_header = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GET",
                    "access-control-request-headers": "x-extra",
                },
            )
            actual = self.client.get(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-private-network": "true",
                },
            )

        assert allowed[ACCESS_CONTROL_ALLOW_METHODS] == "GET, OPTIONS"
        assert allowed[ACCESS_CONTROL_ALLOW_HEADERS] == "content-type"
        assert ACCESS_CONTROL_ALLOW_CREDENTIALS not in allowed
        assert ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK not in allowed
        assert ACCESS_CONTROL_ALLOW_ORIGIN not in over_method
        assert ACCESS_CONTROL_ALLOW_ORIGIN not in over_header
        assert ACCESS_CONTROL_ALLOW_CREDENTIALS not in actual
        assert ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK not in actual

    def test_policy_private_network_decision(self):
        seen = []

        def policy(context):
            seen.append(context.private_network)
            return CorsPolicy(
                methods=["GET"],
                headers=[],
                allow_private_network=True,
            )

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "OPTIONS"],
            CORS_ALLOW_HEADERS=[],
            CORS_ALLOW_PRIVATE_NETWORK=True,
            CORS_REQUEST_POLICY=policy,
        ):
            allowed = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GET",
                    "access-control-request-private-network": "true",
                },
            )
            denied = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GET",
                },
            )

        assert allowed[ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK] == "true"
        assert ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK not in denied
        assert seen == [True, False]

    def test_malformed_origins_are_rejected_before_regex_matching(self):
        def policy(context):
            return CorsPolicy(methods=["GET"], headers=[])

        with self.settings(
            CORS_ALLOWED_ORIGIN_REGEXES=[r".*"],
            CORS_ALLOW_METHODS=["GET", "OPTIONS"],
            CORS_ALLOW_HEADERS=[],
            CORS_REQUEST_POLICY=policy,
        ):
            for origin in (
                "https://allowed.test/path",
                "https://user@allowed.test",
                "https://user:pass@allowed.test",
                "https://one.test, https://two.test",
                "https://allowed.test]",
                "https://allowed.test:bad",
            ):
                with self.subTest(origin=origin):
                    resp = self.client.get("/", headers={"origin": origin})
                    assert ACCESS_CONTROL_ALLOW_ORIGIN not in resp

    def test_invalid_method_and_header_names_are_rejected(self):
        def policy(context):
            return CorsPolicy(methods=["GET"], headers=["x-good"])

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "OPTIONS"],
            CORS_ALLOW_HEADERS=["x-good", "x-bad"],
            CORS_REQUEST_POLICY=policy,
        ):
            bad_method = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GE T",
                },
            )
            bad_header = self.client.options(
                "/",
                headers={
                    "origin": "https://allowed.test",
                    "access-control-request-method": "GET",
                    "access-control-request-headers": "x-good, bad header",
                },
            )

        assert ACCESS_CONTROL_ALLOW_ORIGIN not in bad_method
        assert ACCESS_CONTROL_ALLOW_ORIGIN not in bad_header

    def test_static_allowed_origin_can_be_rejected_by_policy(self):
        def policy(context):
            return None

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_REQUEST_POLICY=policy,
        ):
            resp = self.client.get(
                "/", headers={"origin": "https://allowed.test"}
            )

        assert ACCESS_CONTROL_ALLOW_ORIGIN not in resp
        assert "origin" in resp["vary"].lower()

    def test_policy_exception_is_rejection_and_is_logged(self):
        def policy(context):
            raise RuntimeError("policy exploded")

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_REQUEST_POLICY=policy,
        ), self.assertLogs("corsheaders.middleware", level="ERROR") as logs:
            resp = self.client.get(
                "/", headers={"origin": "https://allowed.test"}
            )

        assert resp.status_code == HTTPStatus.OK
        assert ACCESS_CONTROL_ALLOW_ORIGIN not in resp
        assert "origin" in resp["vary"].lower()
        assert logs.records[0].exc_info is not None
        assert "policy exploded" in str(logs.records[0].exc_info[1])

    def test_actual_request_credentials_are_limited_by_policy(self):
        def policy(context):
            return CorsPolicy(allow_credentials=False)

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_CREDENTIALS=True,
            CORS_REQUEST_POLICY=policy,
        ):
            resp = self.client.get(
                "/", headers={"origin": "https://allowed.test"}
            )

        assert resp[ACCESS_CONTROL_ALLOW_ORIGIN] == "https://allowed.test"
        assert ACCESS_CONTROL_ALLOW_CREDENTIALS not in resp

    def test_explicit_policy_methods_restrict_actual_requests(self):
        def policy(context):
            return CorsPolicy(methods=["GET"], headers=[])

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "POST", "OPTIONS"],
            CORS_REQUEST_POLICY=policy,
        ):
            allowed = self.client.get(
                "/", headers={"origin": "https://allowed.test"}
            )
            denied = self.client.post(
                "/", headers={"origin": "https://allowed.test"}
            )

        assert allowed[ACCESS_CONTROL_ALLOW_ORIGIN] == "https://allowed.test"
        assert ACCESS_CONTROL_ALLOW_ORIGIN not in denied

    def test_mapping_policy_can_reject(self):
        def policy(context):
            return {"allowed": False, "methods": ["GET"]}

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_REQUEST_POLICY=policy,
        ):
            resp = self.client.get(
                "/", headers={"origin": "https://allowed.test"}
            )

        assert ACCESS_CONTROL_ALLOW_ORIGIN not in resp

    async def test_async_policy_matches_sync_behaviour(self):
        def policy(context):
            return CorsPolicy(methods=["GET"], headers=["x-one"])

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "OPTIONS"],
            CORS_ALLOW_HEADERS=["x-one", "x-two"],
            CORS_REQUEST_POLICY=policy,
        ):
            resp = await self.async_client.options(
                "/async/",
                origin="https://allowed.test",
                access_control_request_method="GET",
                access_control_request_headers="x-one, x-two",
            )

        assert resp.status_code == HTTPStatus.OK
        assert ACCESS_CONTROL_ALLOW_ORIGIN not in resp
        assert "origin" in resp["vary"].lower()

    async def test_async_policy_can_be_a_coroutine(self):
        async def policy(context):
            return CorsPolicy(methods=["GET"], headers=[])

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://allowed.test"],
            CORS_ALLOW_METHODS=["GET", "OPTIONS"],
            CORS_ALLOW_HEADERS=[],
            CORS_REQUEST_POLICY=policy,
        ):
            resp = await self.async_client.options(
                "/async/",
                origin="https://allowed.test",
                access_control_request_method="GET",
            )

        assert resp[ACCESS_CONTROL_ALLOW_ORIGIN] == "https://allowed.test"
        assert resp[ACCESS_CONTROL_ALLOW_METHODS] == "GET"

    async def test_two_concurrent_origins_do_not_share_policy_results(self):
        def policy(context):
            if context.origin == "https://one.test":
                return CorsPolicy(methods=["GET"], headers=[])
            return CorsPolicy(methods=["POST"], headers=[])

        with self.settings(
            CORS_ALLOWED_ORIGINS=["https://one.test", "https://two.test"],
            CORS_ALLOW_METHODS=["GET", "POST", "OPTIONS"],
            CORS_ALLOW_HEADERS=[],
            CORS_REQUEST_POLICY=policy,
        ):
            first, second = await asyncio.gather(
                self.async_client.options(
                    "/async/",
                    origin="https://one.test",
                    access_control_request_method="GET",
                ),
                self.async_client.options(
                    "/async/",
                    origin="https://two.test",
                    access_control_request_method="POST",
                ),
            )

        assert first[ACCESS_CONTROL_ALLOW_ORIGIN] == "https://one.test"
        assert first[ACCESS_CONTROL_ALLOW_METHODS] == "GET"
        assert second[ACCESS_CONTROL_ALLOW_ORIGIN] == "https://two.test"
        assert second[ACCESS_CONTROL_ALLOW_METHODS] == "POST"
