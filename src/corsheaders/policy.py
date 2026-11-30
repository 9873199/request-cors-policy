from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, urlsplit

_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*$")
_ORIGIN_FORBIDDEN_RE = re.compile(r"[\x00-\x20\x7f]")


def is_valid_token(value: object) -> bool:
    return isinstance(value, str) and bool(_TOKEN_RE.fullmatch(value))


def parse_header_names(value: str | None) -> frozenset[str] | None:
    if value is None:
        return frozenset()
    value = value.strip()
    if not value:
        return frozenset()
    names: set[str] = set()
    for part in value.split(","):
        name = part.strip()
        if not name or not is_valid_token(name):
            return None
        names.add(name.lower())
    return frozenset(names)


def parse_origin(origin: str) -> SplitResult | None:
    if origin in ("null", "file://"):
        return urlsplit(origin)
    if not origin or origin != origin.strip():
        return None
    if any(character in origin for character in (",", "\\", "?", "#")):
        return None
    if _ORIGIN_FORBIDDEN_RE.search(origin):
        return None
    try:
        url = urlsplit(origin)
    except ValueError:
        return None
    if not _SCHEME_RE.fullmatch(url.scheme) or not url.netloc:
        return None
    if url.username is not None or url.password is not None:
        return None
    if url.path or url.query or url.fragment:
        return None
    try:
        hostname = url.hostname
        _ = url.port
    except ValueError:
        return None
    if not hostname:
        return None
    netloc = url.netloc
    if netloc.count("@") or netloc.endswith(":"):
        return None
    if "%" in netloc and not netloc.startswith("["):
        return None
    if "[" in netloc or "]" in netloc:
        if not (netloc.startswith("[") and "]" in netloc):
            return None
        host_part = netloc[1 : netloc.index("]")]
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError:
            return None
        remainder = netloc[netloc.index("]") + 1 :]
        if remainder and not remainder.startswith(":"):
            return None
    elif netloc.count(":") > 1:
        return None
    return url


@dataclass(frozen=True, init=False)
class CorsRequest:
    origin: str
    method: str | None
    headers: frozenset[str]
    private_network: bool
    url: SplitResult | None
    request: Any
    is_preflight: bool
    actual_method: str

    def __init__(
        self,
        origin: str,
        method: str | None = None,
        headers: Iterable[str] | str | None = None,
        private_network: bool = False,
        *,
        url: SplitResult | None = None,
        request: Any = None,
        is_preflight: bool = False,
        actual_method: str | None = None,
        request_method: str | None = None,
        preflight_method: str | None = None,
        requested_method: str | None = None,
        request_headers: Iterable[str] | str | None = None,
        requested_headers: Iterable[str] | str | None = None,
        header_names: Iterable[str] | str | None = None,
        private_network_requested: bool | None = None,
        requested_private_network: bool | None = None,
        is_private_network: bool | None = None,
        **kwargs: Any,
    ) -> None:
        if kwargs:
            raise TypeError(
                f"Unexpected keyword arguments: {', '.join(sorted(kwargs))}"
            )
        if method is None:
            method = preflight_method or requested_method
        if request_method is not None:
            actual_method = request_method
        if request_headers is not None:
            headers = request_headers
        if requested_headers is not None:
            headers = requested_headers
        if header_names is not None:
            headers = header_names
        if private_network_requested is not None:
            private_network = private_network_requested
        if requested_private_network is not None:
            private_network = requested_private_network
        if is_private_network is not None:
            private_network = is_private_network
        if headers is None:
            header_set: frozenset[str] = frozenset()
        elif isinstance(headers, str):
            parsed_headers = parse_header_names(headers)
            if parsed_headers is None:
                raise ValueError("Invalid header names")
            header_set = parsed_headers
        else:
            header_set = frozenset(str(name).lower() for name in headers)
        object.__setattr__(self, "origin", origin)
        object.__setattr__(self, "method", method)
        object.__setattr__(self, "headers", header_set)
        object.__setattr__(self, "private_network", private_network)
        object.__setattr__(self, "url", url)
        object.__setattr__(self, "request", request)
        object.__setattr__(self, "is_preflight", is_preflight)
        object.__setattr__(self, "actual_method", actual_method or "")

    @property
    def request_method(self) -> str:
        return self.actual_method

    @property
    def preflight_method(self) -> str | None:
        return self.method if self.is_preflight else None

    @property
    def requested_method(self) -> str | None:
        return self.method

    @property
    def request_headers(self) -> frozenset[str]:
        return self.headers

    @property
    def requested_headers(self) -> frozenset[str]:
        return self.headers

    @property
    def header_names(self) -> frozenset[str]:
        return self.headers

    @property
    def private_network_requested(self) -> bool:
        return self.private_network

    @property
    def requested_private_network(self) -> bool:
        return self.private_network

    @property
    def is_private_network(self) -> bool:
        return self.private_network

    @property
    def origin_url(self) -> SplitResult | None:
        return self.url

    @property
    def parsed_origin(self) -> SplitResult | None:
        return self.url

    def __getattr__(self, name: str) -> Any:
        request = object.__getattribute__(self, "request")
        if request is not None:
            return getattr(request, name)
        raise AttributeError(name)


@dataclass(frozen=True, init=False)
class CorsPolicy:
    methods: tuple[str, ...] | None
    headers: tuple[str, ...] | None
    allow_credentials: bool | None
    allow_private_network: bool | None

    def __init__(
        self,
        methods: Iterable[str] | str | None = None,
        headers: Iterable[str] | str | None = None,
        allow_credentials: bool | None = None,
        allow_private_network: bool | None = None,
        **kwargs: Any,
    ) -> None:
        aliases = {
            "allowed_methods": "methods",
            "allow_methods": "methods",
            "request_methods": "methods",
            "allowed_headers": "headers",
            "allow_headers": "headers",
            "request_headers": "headers",
            "credentials": "allow_credentials",
            "allowed_credentials": "allow_credentials",
            "private_network": "allow_private_network",
            "allowed_private_network": "allow_private_network",
            "private_network_access": "allow_private_network",
            "allow_private_network_access": "allow_private_network",
        }
        values = {
            "methods": methods,
            "headers": headers,
            "allow_credentials": allow_credentials,
            "allow_private_network": allow_private_network,
        }
        for key, value in kwargs.items():
            target = aliases.get(key)
            if target is None:
                raise TypeError(f"Unexpected keyword argument: {key}")
            values[target] = value
        object.__setattr__(self, "methods", _coerce_methods(values["methods"]))
        object.__setattr__(self, "headers", _coerce_headers(values["headers"]))
        object.__setattr__(
            self,
            "allow_credentials",
            _coerce_bool(values["allow_credentials"]),
        )
        object.__setattr__(
            self,
            "allow_private_network",
            _coerce_bool(values["allow_private_network"]),
        )

    @property
    def allowed_methods(self) -> tuple[str, ...] | None:
        return self.methods

    @property
    def allow_methods(self) -> tuple[str, ...] | None:
        return self.methods

    @property
    def allowed_headers(self) -> tuple[str, ...] | None:
        return self.headers

    @property
    def allow_headers(self) -> tuple[str, ...] | None:
        return self.headers

    @property
    def credentials(self) -> bool | None:
        return self.allow_credentials

    @property
    def allowed_credentials(self) -> bool | None:
        return self.allow_credentials

    @property
    def private_network(self) -> bool | None:
        return self.allow_private_network

    @property
    def allowed_private_network(self) -> bool | None:
        return self.allow_private_network


def _coerce_bool(value: Any) -> bool | None:
    if value is None:
        return None
    return bool(value)


def _coerce_methods(value: Any) -> tuple[str, ...] | None:
    if value is None:
        return None
    return _dedupe_names(_iter_names(value), key=str.upper)


def _coerce_headers(value: Any) -> tuple[str, ...] | None:
    if value is None:
        return None
    return _dedupe_names(
        (name.lower() for name in _iter_names(value)),
        key=str,
    )


def _dedupe_names(
    names: Iterable[str], *, key: Callable[[str], str]
) -> tuple[str, ...]:
    result: list[str] = []
    seen: set[str] = set()
    for name in names:
        lookup = key(name)
        if lookup not in seen:
            seen.add(lookup)
            result.append(name)
    return tuple(result)


def _iter_names(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        values: Iterable[Any] = value.split(",")
    else:
        values = value
    for item in values:
        if not isinstance(item, str):
            raise TypeError("Names must be strings")
        name = item.strip()
        if not name or not is_valid_token(name):
            raise ValueError("Invalid name")
        yield name


CORSRequest = CorsRequest
CorsRequestContext = CorsRequest
RequestContext = CorsRequest
RequestInfo = CorsRequest
CORSRequestPolicy = CorsPolicy
CorsPolicyResult = CorsPolicy
RequestPolicy = CorsPolicy
Policy = CorsPolicy


__all__ = [
    "CORSRequest",
    "CORSRequestPolicy",
    "CorsPolicy",
    "CorsPolicyResult",
    "CorsRequest",
    "CorsRequestContext",
    "Policy",
    "RequestContext",
    "RequestInfo",
    "RequestPolicy",
    "is_valid_token",
    "parse_header_names",
    "parse_origin",
]
