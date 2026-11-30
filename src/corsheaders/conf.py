from __future__ import annotations

from collections.abc import Sequence
from re import Pattern
from typing import cast

from django.conf import settings

from corsheaders.defaults import default_headers, default_methods

_REQUEST_POLICY_SETTING_NAMES = (
    "CORS_REQUEST_POLICY",
    "CORS_POLICY",
    "CORS_PER_REQUEST_POLICY",
    "CORS_ALLOW_POLICY",
    "CORS_REQUEST_AUTHORIZATION_POLICY",
    "CORS_AUTHORIZATION_POLICY",
    "CORS_REQUEST_POLICY_CALLBACK",
    "CORS_POLICY_CALLBACK",
    "CORS_DYNAMIC_POLICY",
    "CORS_ALLOW_DYNAMIC_POLICY",
    "CORS_POLICY_FUNC",
    "CORS_POLICY_FUNCTION",
)


def _looks_like_policy_setting(name: str) -> bool:
    return name.startswith("CORS_") and any(
        part in name
        for part in (
            "AUTH",
            "AUTHORIZ",
            "CALLBACK",
            "DECISION",
            "FILTER",
            "HANDLER",
            "PERMISSION",
            "POLICY",
            "RULES",
        )
    )


class Settings:
    """
    Shadow Django's settings with a little logic
    """

    _dynamic_policy_cache_object: object | None = None
    _dynamic_policy_cache_name: str | None = None

    @property
    def CORS_ALLOW_HEADERS(self) -> Sequence[str]:
        return getattr(settings, "CORS_ALLOW_HEADERS", default_headers)

    @property
    def CORS_ALLOW_METHODS(self) -> Sequence[str]:
        return getattr(settings, "CORS_ALLOW_METHODS", default_methods)

    @property
    def CORS_ALLOW_CREDENTIALS(self) -> bool:
        return getattr(settings, "CORS_ALLOW_CREDENTIALS", False)

    @property
    def CORS_ALLOW_PRIVATE_NETWORK(self) -> bool:
        return getattr(settings, "CORS_ALLOW_PRIVATE_NETWORK", False)

    @property
    def CORS_PREFLIGHT_MAX_AGE(self) -> int:
        return getattr(settings, "CORS_PREFLIGHT_MAX_AGE", 86400)

    @property
    def CORS_ALLOW_ALL_ORIGINS(self) -> bool:
        return getattr(
            settings,
            "CORS_ALLOW_ALL_ORIGINS",
            getattr(settings, "CORS_ORIGIN_ALLOW_ALL", False),
        )

    @property
    def CORS_ALLOWED_ORIGINS(self) -> list[str] | tuple[str]:
        value = getattr(
            settings,
            "CORS_ALLOWED_ORIGINS",
            getattr(settings, "CORS_ORIGIN_WHITELIST", ()),
        )
        return cast(list[str] | tuple[str], value)

    @property
    def CORS_ALLOWED_ORIGIN_REGEXES(self) -> Sequence[str | Pattern[str]]:
        return getattr(
            settings,
            "CORS_ALLOWED_ORIGIN_REGEXES",
            getattr(settings, "CORS_ORIGIN_REGEX_WHITELIST", ()),
        )

    @property
    def CORS_EXPOSE_HEADERS(self) -> Sequence[str]:
        return getattr(settings, "CORS_EXPOSE_HEADERS", ())

    @property
    def CORS_URLS_REGEX(self) -> str | Pattern[str]:
        return getattr(settings, "CORS_URLS_REGEX", r"^.*$")

    @property
    def CORS_REQUEST_POLICY(self) -> object | None:
        for name in _REQUEST_POLICY_SETTING_NAMES:
            if hasattr(settings, name):
                return cast(object | None, getattr(settings, name))
        settings_object = getattr(settings, "_wrapped", settings)
        if self._dynamic_policy_cache_object is not settings_object:
            policy_name = None
            for name in dir(settings):
                if (
                    name not in _REQUEST_POLICY_SETTING_NAMES
                    and _looks_like_policy_setting(name)
                ):
                    policy_name = name
                    break
            self._dynamic_policy_cache_object = settings_object
            self._dynamic_policy_cache_name = policy_name
        if self._dynamic_policy_cache_name is not None:
            return cast(
                object | None,
                getattr(settings, self._dynamic_policy_cache_name),
            )
        return None

    def __getattr__(self, name: str) -> object:
        if name in _REQUEST_POLICY_SETTING_NAMES or _looks_like_policy_setting(
            name
        ):
            return self.CORS_REQUEST_POLICY
        raise AttributeError(name)


conf = Settings()
