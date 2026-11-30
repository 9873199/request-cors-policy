from __future__ import annotations

import inspect
import logging
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, urlsplit

from asgiref.sync import iscoroutinefunction, markcoroutinefunction
from django.http import HttpRequest, HttpResponse
from django.http.response import HttpResponseBase
from django.utils.cache import patch_vary_headers

from corsheaders.conf import conf
from corsheaders.policy import (
    CorsPolicy,
    CorsRequest,
    is_valid_token,
    parse_header_names,
    parse_origin,
)
from corsheaders.signals import check_request_enabled

logger = logging.getLogger(__name__)

__all__ = [
    "ACCESS_CONTROL_ALLOW_CREDENTIALS",
    "ACCESS_CONTROL_ALLOW_HEADERS",
    "ACCESS_CONTROL_ALLOW_METHODS",
    "ACCESS_CONTROL_ALLOW_ORIGIN",
    "ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK",
    "ACCESS_CONTROL_EXPOSE_HEADERS",
    "ACCESS_CONTROL_MAX_AGE",
    "ACCESS_CONTROL_REQUEST_HEADERS",
    "ACCESS_CONTROL_REQUEST_METHOD",
    "ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK",
    "CorsMiddleware",
    "CorsPolicy",
    "CorsRequest",
]

ACCESS_CONTROL_ALLOW_ORIGIN = "access-control-allow-origin"
ACCESS_CONTROL_EXPOSE_HEADERS = "access-control-expose-headers"
ACCESS_CONTROL_ALLOW_CREDENTIALS = "access-control-allow-credentials"
ACCESS_CONTROL_ALLOW_HEADERS = "access-control-allow-headers"
ACCESS_CONTROL_ALLOW_METHODS = "access-control-allow-methods"
ACCESS_CONTROL_MAX_AGE = "access-control-max-age"
ACCESS_CONTROL_REQUEST_METHOD = "access-control-request-method"
ACCESS_CONTROL_REQUEST_HEADERS = "access-control-request-headers"
ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK = "access-control-request-private-network"
ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK = "access-control-allow-private-network"

_POLICY_NOT_CALLED = object()
_POLICY_ERROR = object()
_MISSING = object()

_CONTEXT_PARAMETER_NAMES = {
    "context",
    "cors_req",
    "cors_request",
    "ctx",
    "info",
    "policy_request",
    "req",
    "request",
    "request_context",
    "request_info",
}

_METHOD_FIELD_NAMES = (
    "methods",
    "allowed_methods",
    "allow_methods",
    "request_methods",
    "allowed_request_methods",
)
_HEADER_FIELD_NAMES = (
    "headers",
    "allowed_headers",
    "allow_headers",
    "request_headers",
    "allowed_request_headers",
)
_CREDENTIALS_FIELD_NAMES = (
    "allow_credentials",
    "allowed_credentials",
    "credentials",
)
_PRIVATE_NETWORK_FIELD_NAMES = (
    "allow_private_network",
    "allowed_private_network",
    "private_network",
    "private_network_access",
    "allow_private_network_access",
)
_ALLOWED_FIELD_NAMES = (
    "allowed",
    "allow",
    "is_allowed",
    "origin_allowed",
    "allow_origin",
)


@dataclass(frozen=True)
class _Preparation:
    enabled: bool
    preflight: bool
    origin: str | None
    url: SplitResult | None
    origin_allowed: bool
    policy_configured: bool
    context: CorsRequest | None
    requested_method_key: str | None
    requested_headers: frozenset[str]
    invalid: bool


@dataclass(frozen=True)
class _Decision:
    enabled: bool
    preflight: bool
    allowed: bool
    origin: str | None
    url: SplitResult | None
    methods: tuple[str, ...]
    headers: tuple[str, ...]
    allow_credentials: bool
    allow_private_network: bool
    policy_applied: bool


@dataclass(frozen=True)
class _NormalizedPolicy:
    methods: tuple[str, ...] | None
    headers: tuple[str, ...] | None
    allow_credentials: bool | None
    allow_private_network: bool | None


class CorsMiddleware:
    sync_capable = True
    async_capable = True

    def __init__(
        self,
        get_response: (
            Callable[[HttpRequest], HttpResponseBase]
            | Callable[[HttpRequest], Awaitable[HttpResponseBase]]
        ),
        policy: Any = None,
        *,
        request_policy: Any = None,
        cors_policy: Any = None,
    ) -> None:
        self.get_response = get_response
        self.async_mode = iscoroutinefunction(self.get_response)
        self.request_policy = (
            request_policy
            if request_policy is not None
            else policy
            if policy is not None
            else cors_policy
        )

        if self.async_mode:
            # Mark the class as async-capable, but do the actual switch

            # inside __call__ to avoid swapping out dunder methods
            markcoroutinefunction(self)

    def __call__(
        self, request: HttpRequest
    ) -> HttpResponseBase | Awaitable[HttpResponseBase]:
        if self.async_mode:
            return self.__acall__(request)
        response: HttpResponseBase | None = self.check_preflight(request)
        if response is None:
            result = self.get_response(request)
            assert isinstance(result, HttpResponseBase)
            response = result
        self.add_response_headers(request, response)
        return response

    async def __acall__(self, request: HttpRequest) -> HttpResponseBase:
        preparation = self._prepare(request)
        policy = self._get_request_policy()
        if (
            preparation.origin_allowed
            and preparation.policy_configured
            and preparation.context is not None
            and not preparation.invalid
        ):
            policy_result = await self._acall_policy(
                policy, preparation.context, request
            )
        else:
            policy_result = _POLICY_NOT_CALLED
        decision = self._decide(preparation, policy_result)
        request._cors_decision = decision  # type: ignore [attr-defined]
        if decision.preflight:
            response: HttpResponseBase = HttpResponse(
                headers={"content-length": "0"}
            )
        else:
            result = self.get_response(request)
            assert not isinstance(result, HttpResponseBase)
            response = await result
        self._apply_response_headers(request, response, decision)
        return response

    def check_preflight(self, request: HttpRequest) -> HttpResponseBase | None:
        """
        Generate a response for CORS preflight requests.
        """
        preparation = self._prepare(request)
        policy = self._get_request_policy()
        if (
            preparation.origin_allowed
            and preparation.policy_configured
            and preparation.context is not None
            and not preparation.invalid
        ):
            policy_result = self._call_policy(
                policy, preparation.context, request
            )
        else:
            policy_result = _POLICY_NOT_CALLED
        decision = self._decide(preparation, policy_result)
        request._cors_decision = decision  # type: ignore [attr-defined]
        if decision.preflight:
            return HttpResponse(headers={"content-length": "0"})
        return None

    def add_response_headers(
        self, request: HttpRequest, response: HttpResponseBase
    ) -> HttpResponseBase:
        """
        Add the respective CORS headers
        """
        decision = getattr(request, "_cors_decision", None)
        if decision is None:
            decision = self._decide(self._prepare(request))
        return self._apply_response_headers(request, response, decision)

    def _get_request_policy(self) -> Any:
        if self.request_policy is not None:
            return self.request_policy
        return conf.CORS_REQUEST_POLICY

    def _prepare(self, request: HttpRequest) -> _Preparation:
        enabled = self.is_enabled(request)
        request._cors_enabled = enabled  # type: ignore [attr-defined]
        if not enabled:
            return _Preparation(
                enabled=False,
                preflight=False,
                origin=None,
                url=None,
                origin_allowed=False,
                policy_configured=False,
                context=None,
                requested_method_key=None,
                requested_headers=frozenset(),
                invalid=False,
            )

        preflight = (
            request.method == "OPTIONS"
            and "access-control-request-method" in request.headers
        )
        origin = request.headers.get("origin")
        policy = self._get_request_policy()

        if not origin:
            return _Preparation(
                enabled=True,
                preflight=preflight,
                origin=None,
                url=None,
                origin_allowed=False,
                policy_configured=policy is not None,
                context=None,
                requested_method_key=None,
                requested_headers=frozenset(),
                invalid=False,
            )

        if policy is None:
            try:
                url = urlsplit(origin)
            except ValueError:
                url = None
            if url is None:
                return _Preparation(
                    enabled=True,
                    preflight=preflight,
                    origin=origin,
                    url=None,
                    origin_allowed=False,
                    policy_configured=False,
                    context=None,
                    requested_method_key=None,
                    requested_headers=frozenset(),
                    invalid=False,
                )
        else:
            url = parse_origin(origin)
            if url is None:
                return _Preparation(
                    enabled=True,
                    preflight=preflight,
                    origin=origin,
                    url=None,
                    origin_allowed=False,
                    policy_configured=True,
                    context=None,
                    requested_method_key=None,
                    requested_headers=frozenset(),
                    invalid=True,
                )

        origin_allowed = conf.CORS_ALLOW_ALL_ORIGINS
        if not origin_allowed:
            origin_allowed = bool(
                self.origin_found_in_white_lists(origin, url)
                or self.check_signal(request)
            )
        if not origin_allowed:
            return _Preparation(
                enabled=True,
                preflight=preflight,
                origin=origin,
                url=url,
                origin_allowed=False,
                policy_configured=policy is not None,
                context=None,
                requested_method_key=None,
                requested_headers=frozenset(),
                invalid=False,
            )

        if policy is None:
            return _Preparation(
                enabled=True,
                preflight=preflight,
                origin=origin,
                url=url,
                origin_allowed=True,
                policy_configured=False,
                context=None,
                requested_method_key=None,
                requested_headers=frozenset(),
                invalid=False,
            )

        if preflight:
            method = request.headers.get("access-control-request-method")
            method_value = method or ""
            if not is_valid_token(method_value):
                return _Preparation(
                    enabled=True,
                    preflight=True,
                    origin=origin,
                    url=url,
                    origin_allowed=True,
                    policy_configured=True,
                    context=None,
                    requested_method_key=None,
                    requested_headers=frozenset(),
                    invalid=True,
                )
            requested_headers = parse_header_names(
                request.headers.get(ACCESS_CONTROL_REQUEST_HEADERS)
            )
            if requested_headers is None:
                return _Preparation(
                    enabled=True,
                    preflight=True,
                    origin=origin,
                    url=url,
                    origin_allowed=True,
                    policy_configured=True,
                    context=None,
                    requested_method_key=None,
                    requested_headers=frozenset(),
                    invalid=True,
                )
            method = method_value
            requested_method_key = method_value.upper()
        else:
            method = request.method
            if not is_valid_token(method or ""):
                return _Preparation(
                    enabled=True,
                    preflight=False,
                    origin=origin,
                    url=url,
                    origin_allowed=True,
                    policy_configured=True,
                    context=None,
                    requested_method_key=None,
                    requested_headers=frozenset(),
                    invalid=True,
                )
            requested_method_key = method.upper()
            requested_headers = frozenset()

        context = CorsRequest(
            origin=origin,
            method=method,
            headers=requested_headers,
            private_network=self._private_network_requested(request),
            url=url,
            request=request,
            is_preflight=preflight,
            actual_method=request.method,
        )
        return _Preparation(
            enabled=True,
            preflight=preflight,
            origin=origin,
            url=url,
            origin_allowed=True,
            policy_configured=True,
            context=context,
            requested_method_key=requested_method_key,
            requested_headers=requested_headers,
            invalid=False,
        )

    def _decide(
        self,
        preparation: _Preparation,
        policy_result: Any = _POLICY_NOT_CALLED,
    ) -> _Decision:
        if not preparation.enabled:
            return _Decision(
                enabled=False,
                preflight=False,
                allowed=False,
                origin=None,
                url=None,
                methods=(),
                headers=(),
                allow_credentials=False,
                allow_private_network=False,
                policy_applied=False,
            )

        if (
            preparation.origin is None
            or not preparation.origin_allowed
            or preparation.url is None
        ):
            return self._deny(preparation, preparation.policy_configured)

        if not preparation.policy_configured:
            return _Decision(
                enabled=True,
                preflight=preparation.preflight,
                allowed=True,
                origin=preparation.origin,
                url=preparation.url,
                methods=tuple(conf.CORS_ALLOW_METHODS),
                headers=tuple(conf.CORS_ALLOW_HEADERS),
                allow_credentials=bool(conf.CORS_ALLOW_CREDENTIALS),
                allow_private_network=bool(conf.CORS_ALLOW_PRIVATE_NETWORK),
                policy_applied=False,
            )

        if (
            preparation.invalid
            or preparation.context is None
            or policy_result is _POLICY_NOT_CALLED
            or policy_result is _POLICY_ERROR
        ):
            return self._deny(preparation, True)

        normalized = _normalize_policy_result(policy_result)
        if normalized is None:
            return self._deny(preparation, True)

        static_methods = tuple(conf.CORS_ALLOW_METHODS)
        static_headers = tuple(conf.CORS_ALLOW_HEADERS)
        static_method_lookup = {
            str(method).upper(): str(method) for method in static_methods
        }
        static_header_lookup = {
            str(header).lower(): str(header) for header in static_headers
        }
        static_method_keys = set(static_method_lookup)
        static_header_keys = set(static_header_lookup)

        if normalized.methods is None:
            methods = static_methods
            method_keys = static_method_keys
        else:
            methods = tuple(
                static_method_lookup[method.upper()]
                for method in normalized.methods
                if method.upper() in static_method_keys
            )
            method_keys = {method.upper() for method in methods}

        if normalized.headers is None:
            headers = static_headers
            header_keys = static_header_keys
        else:
            headers = tuple(
                static_header_lookup[header.lower()]
                for header in normalized.headers
                if header.lower() in static_header_keys
            )
            header_keys = {header.lower() for header in headers}

        allow_credentials = (
            bool(conf.CORS_ALLOW_CREDENTIALS)
            and normalized.allow_credentials is not False
        )
        allow_private_network = (
            bool(conf.CORS_ALLOW_PRIVATE_NETWORK)
            and normalized.allow_private_network is not False
        )

        if preparation.preflight:
            if preparation.requested_method_key not in method_keys:
                return self._deny(preparation, True)
            if not preparation.requested_headers <= header_keys:
                return self._deny(preparation, True)
        elif (
            normalized.methods is not None
            and preparation.requested_method_key not in method_keys
        ):
            return self._deny(preparation, True)

        return _Decision(
            enabled=True,
            preflight=preparation.preflight,
            allowed=True,
            origin=preparation.origin,
            url=preparation.url,
            methods=tuple(methods),
            headers=tuple(headers),
            allow_credentials=allow_credentials,
            allow_private_network=allow_private_network,
            policy_applied=True,
        )

    def _deny(self, preparation: _Preparation, policy_applied: bool) -> _Decision:
        return _Decision(
            enabled=preparation.enabled,
            preflight=preparation.preflight,
            allowed=False,
            origin=preparation.origin,
            url=preparation.url,
            methods=(),
            headers=(),
            allow_credentials=False,
            allow_private_network=False,
            policy_applied=policy_applied,
        )

    def _apply_response_headers(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        decision: _Decision,
    ) -> HttpResponseBase:
        if not decision.enabled:
            return response

        patch_vary_headers(response, ("origin",))

        if not decision.allowed or not decision.origin:
            return response

        if conf.CORS_ALLOW_ALL_ORIGINS and not decision.allow_credentials:
            response[ACCESS_CONTROL_ALLOW_ORIGIN] = "*"
        else:
            response[ACCESS_CONTROL_ALLOW_ORIGIN] = decision.origin

        if decision.allow_credentials:
            response[ACCESS_CONTROL_ALLOW_CREDENTIALS] = "true"

        if len(conf.CORS_EXPOSE_HEADERS):
            response[ACCESS_CONTROL_EXPOSE_HEADERS] = ", ".join(
                conf.CORS_EXPOSE_HEADERS
            )

        if request.method == "OPTIONS":
            response[ACCESS_CONTROL_ALLOW_HEADERS] = ", ".join(decision.headers)
            response[ACCESS_CONTROL_ALLOW_METHODS] = ", ".join(decision.methods)
            if conf.CORS_PREFLIGHT_MAX_AGE:
                response[ACCESS_CONTROL_MAX_AGE] = str(conf.CORS_PREFLIGHT_MAX_AGE)

        if (
            decision.allow_private_network
            and self._private_network_requested(request)
        ):
            response[ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK] = "true"

        return response

    def _private_network_requested(self, request: HttpRequest) -> bool:
        value = request.headers.get(ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK)
        return isinstance(value, str) and value.strip().lower() == "true"

    def _call_policy(
        self, policy: Any, context: CorsRequest, request: HttpRequest
    ) -> Any:
        try:
            result = self._invoke_policy(policy, context, request)
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                logger.error(
                    "CORS request policy returned an awaitable in synchronous "
                    "middleware for origin %r and method %r",
                    context.origin,
                    context.method,
                )
                return _POLICY_ERROR
            return result
        except Exception as exc:
            request._cors_policy_error = exc  # type: ignore [attr-defined]
            logger.exception(
                "CORS request policy raised an exception for origin %r and "
                "method %r",
                context.origin,
                context.method,
            )
            return _POLICY_ERROR

    async def _acall_policy(
        self, policy: Any, context: CorsRequest, request: HttpRequest
    ) -> Any:
        try:
            result = self._invoke_policy(policy, context, request)
            if inspect.isawaitable(result):
                result = await result
            return result
        except Exception as exc:
            request._cors_policy_error = exc  # type: ignore [attr-defined]
            logger.exception(
                "CORS request policy raised an exception for origin %r and "
                "method %r",
                context.origin,
                context.method,
            )
            return _POLICY_ERROR

    def _invoke_policy(
        self, policy: Any, context: CorsRequest, request: HttpRequest
    ) -> Any:
        values: dict[str, Any] = {
            "context": context,
            "cors_req": context,
            "cors_request": context,
            "ctx": context,
            "info": context,
            "policy_request": context,
            "req": context,
            "request": request,
            "request_context": context,
            "request_info": context,
            "http_request": request,
            "origin": context.origin,
            "method": context.method,
            "request_method": context.actual_method or request.method,
            "actual_method": context.actual_method,
            "preflight_method": context.preflight_method,
            "requested_method": context.method,
            "headers": context.headers,
            "request_headers": context.headers,
            "requested_headers": context.headers,
            "header_names": context.headers,
            "private_network": context.private_network,
            "is_private_network": context.private_network,
            "requested_private_network": context.private_network,
            "private_network_requested": context.private_network,
            "url": context.url,
            "origin_url": context.url,
            "parsed_origin": context.url,
        }
        try:
            signature = inspect.signature(policy)
        except (TypeError, ValueError):
            return policy(context)

        parameters = list(signature.parameters.values())
        has_var_positional = any(
            parameter.kind is inspect.Parameter.VAR_POSITIONAL
            for parameter in parameters
        )
        has_var_keyword = any(
            parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in parameters
        )
        positional_parameters = [
            parameter
            for parameter in parameters
            if parameter.kind
            not in (
                inspect.Parameter.VAR_POSITIONAL,
                inspect.Parameter.VAR_KEYWORD,
            )
        ]

        if not positional_parameters:
            if has_var_keyword:
                return policy(**values)
            if has_var_positional:
                return policy(context)
            return policy()

        if len(positional_parameters) == 1 and not has_var_positional:
            parameter = positional_parameters[0]
            value = (
                context
                if parameter.name in _CONTEXT_PARAMETER_NAMES
                or parameter.name not in values
                else values[parameter.name]
            )
            if parameter.kind is inspect.Parameter.KEYWORD_ONLY:
                return policy(**{parameter.name: value})
            return policy(value)

        args: list[Any] = []
        kwargs: dict[str, Any] = {}
        used_names: set[str] = set()
        for parameter in positional_parameters:
            if parameter.name in values:
                value = values[parameter.name]
            elif parameter.default is not inspect.Parameter.empty:
                continue
            else:
                raise TypeError(
                    "Unsupported CORS policy parameter: "
                    f"{parameter.name}"
                )
            used_names.add(parameter.name)
            if parameter.kind is inspect.Parameter.POSITIONAL_ONLY:
                args.append(value)
            else:
                kwargs[parameter.name] = value

        if has_var_keyword:
            for name, value in values.items():
                if name not in used_names and name not in kwargs:
                    kwargs[name] = value

        return policy(*args, **kwargs)

    def origin_found_in_white_lists(self, origin: str, url: SplitResult) -> bool:
        return (
            (origin == "null" and origin in conf.CORS_ALLOWED_ORIGINS)
            or self._url_in_whitelist(url)
            or self.regex_domain_match(origin)
        )

    def regex_domain_match(self, origin: str) -> bool:
        return any(
            re.match(domain_pattern, origin)
            for domain_pattern in conf.CORS_ALLOWED_ORIGIN_REGEXES
        )

    def is_enabled(self, request: HttpRequest) -> bool:
        return bool(
            re.match(conf.CORS_URLS_REGEX, request.path_info)
        ) or self.check_signal(request)

    def check_signal(self, request: HttpRequest) -> bool:
        signal_responses = check_request_enabled.send(sender=None, request=request)
        return any(return_value for function, return_value in signal_responses)

    def _url_in_whitelist(self, url: SplitResult) -> bool:
        origins = [urlsplit(o) for o in conf.CORS_ALLOWED_ORIGINS]
        return any(
            origin.scheme == url.scheme and origin.netloc == url.netloc
            for origin in origins
        )


def _normalize_policy_result(result: Any) -> _NormalizedPolicy | None:
    if result is None or result is False:
        return None
    if result is True:
        return _NormalizedPolicy(
            methods=None,
            headers=None,
            allow_credentials=None,
            allow_private_network=None,
        )

    try:
        raw_allowed = _MISSING
        if isinstance(result, (tuple, list)):
            if len(result) not in (2, 3, 4):
                return None
            raw_methods = result[0]
            raw_headers = result[1]
            raw_credentials = result[2] if len(result) >= 3 else _MISSING
            raw_private_network = result[3] if len(result) >= 4 else _MISSING
        elif isinstance(result, Mapping) or _has_policy_fields(result):
            raw_allowed = _get_policy_field(result, _ALLOWED_FIELD_NAMES)
            raw_methods = _get_policy_field(result, _METHOD_FIELD_NAMES)
            raw_headers = _get_policy_field(result, _HEADER_FIELD_NAMES)
            raw_credentials = _get_policy_field(
                result, _CREDENTIALS_FIELD_NAMES
            )
            raw_private_network = _get_policy_field(
                result, _PRIVATE_NETWORK_FIELD_NAMES
            )
        else:
            return None

        if raw_allowed is not _MISSING and not bool(raw_allowed):
            return None

        methods = (
            None
            if raw_methods is _MISSING
            else _normalize_methods(raw_methods)
        )
        headers = (
            None
            if raw_headers is _MISSING
            else _normalize_headers(raw_headers)
        )
        allow_credentials = (
            None
            if raw_credentials is _MISSING
            else _normalize_bool(raw_credentials)
        )
        allow_private_network = (
            None
            if raw_private_network is _MISSING
            else _normalize_bool(raw_private_network)
        )
    except Exception:
        logger.warning("Invalid CORS request policy result", exc_info=True)
        return None

    return _NormalizedPolicy(
        methods=methods,
        headers=headers,
        allow_credentials=allow_credentials,
        allow_private_network=allow_private_network,
    )


def _has_policy_fields(result: Any) -> bool:
    return any(
        hasattr(result, name)
        for name in (
            *_METHOD_FIELD_NAMES,
            *_HEADER_FIELD_NAMES,
            *_CREDENTIALS_FIELD_NAMES,
            *_PRIVATE_NETWORK_FIELD_NAMES,
            *_ALLOWED_FIELD_NAMES,
        )
    )


def _get_policy_field(result: Any, names: tuple[str, ...]) -> Any:
    if isinstance(result, Mapping):
        for name in names:
            if name in result:
                return result[name]
        return _MISSING
    for name in names:
        if hasattr(result, name):
            return getattr(result, name)
    return _MISSING


def _normalize_bool(value: Any) -> bool | None:
    if value is None:
        return None
    return bool(value)


def _normalize_methods(value: Any) -> tuple[str, ...] | None:
    if value is None:
        return None
    names = value.split(",") if isinstance(value, str) else value
    methods: list[str] = []
    seen: set[str] = set()
    for name in names:
        if not isinstance(name, str):
            raise TypeError("Method names must be strings")
        method = name.strip()
        if not method:
            continue
        if not is_valid_token(method):
            raise ValueError("Invalid method name")
        key = method.upper()
        if key not in seen:
            seen.add(key)
            methods.append(method)
    return tuple(methods)


def _normalize_headers(value: Any) -> tuple[str, ...] | None:
    if value is None:
        return None
    names = value.split(",") if isinstance(value, str) else value
    headers: list[str] = []
    seen: set[str] = set()
    for name in names:
        if not isinstance(name, str):
            raise TypeError("Header names must be strings")
        header = name.strip().lower()
        if not header:
            continue
        if not is_valid_token(header):
            raise ValueError("Invalid header name")
        if header not in seen:
            seen.add(header)
            headers.append(header)
    return tuple(headers)
