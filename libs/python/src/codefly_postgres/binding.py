"""What one transaction is confined to, and the roles that confine it."""

from __future__ import annotations

import enum
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType

from .errors import (
    InvalidReachError,
    NoBindingError,
    NoPartitionError,
    NoPrincipalError,
    NoReachError,
    UndeclaredSettingError,
    UnknownAccessError,
    UnknownModeError,
    WriteExceedsReadError,
)


class Mode(enum.Enum):
    """Whose rows. There is no third value: crossing a partition is not
    something a Binding can spell."""

    STRICT = "strict"  # its own rows and the rows shared with a scope in reach
    PRIVILEGED = "privileged"  # every principal's rows in the scopes in reach


class Access(enum.Enum):
    """Whether the Binding may write at all."""

    READ = "read"
    READ_WRITE = "read-write"


@dataclass(frozen=True)
class Binding:
    """Everything one transaction is confined to. It is decided before it
    reaches this package, by whatever adapts the application's verified
    caller; nothing here chooses a mode, and no repository is handed one."""

    partition: str  # opaque tenant identity, preserved exactly; nonempty
    principal: str  # whose rows, as "kind:id"; required
    reach: tuple[str, ...]  # the scopes it may read; empty is NoReachError
    mode: Mode  # required
    access: Access  # required
    actor: str = ""  # who is executing, recorded for audit; no policy reads it
    write_mode: Mode | None = None  # whose rows it writes, when narrower than mode
    write_reach: tuple[str, ...] | None = None  # the scopes it may write, when fewer than reach
    # The values of the extra settings the Store declared in Settings.extra, by
    # name. An undeclared key is UndeclaredSettingError; a declared name left
    # out is installed as the empty string, never inherited.
    settings: Mapping[str, str] | None = field(default=None, hash=False)


@dataclass(frozen=True)
class Roles:
    """The NOLOGIN roles the application's migrations created, one per mode and
    access. A store names only the roles its process runs, and each login is
    granted only those: the reader's the read roles, the writer's the write
    roles, never both."""

    strict_read: str = ""
    strict_write: str = ""
    privileged_read: str = ""
    privileged_write: str = ""

    def read(self, mode: Mode) -> str:
        return self.strict_read if mode is Mode.STRICT else self.privileged_read

    def write(self, mode: Mode) -> str:
        return self.strict_write if mode is Mode.STRICT else self.privileged_write

    def validate(self) -> None:
        named = [role for role in (self.strict_read, self.strict_write, self.privileged_read, self.privileged_write) if role]
        if not named:
            raise ValueError("a Postgres store requires the role of at least one mode")
        if len(set(named)) != len(named):
            raise ValueError("the roles of each mode and access must be distinct")
        for role in named:
            # "none" is not a role: assuming it is RESET ROLE.
            if role != role.strip() or len(role.encode()) > 63 or "\x00" in role or role.lower() == "none":
                raise ValueError(f"mode role {role!r} is not a role name")


def access_roles(store: str) -> Roles:
    """The four roles of a store by the naming convention the Go library and
    package rowscope share."""
    return Roles(
        strict_read=f"{store}_strict_read",
        strict_write=f"{store}_strict_write",
        privileged_read=f"{store}_privileged_read",
        privileged_write=f"{store}_privileged_write",
    )


def normalize_binding(binding: Binding, extra: tuple[str, ...] = ()) -> Binding:
    """Validate a Binding and make every default explicit. Nothing here widens:
    a default is the narrower reading. extra are the Store's declared extra
    settings: the result's ``settings`` is a fresh read-only mapping holding
    exactly those names."""
    if not isinstance(binding, Binding):
        raise NoBindingError("no binding on this call")
    # A partition is an opaque identity, not display text. Trimming it would
    # bind a different tenant and could collapse two callers into one RLS scope.
    partition, principal, actor = binding.partition, binding.principal.strip(), binding.actor.strip()
    if not partition:
        raise NoPartitionError("the binding has an empty partition")
    kind, found, identifier = principal.partition(":")
    if not found or not identifier or not kind or not (kind.isascii() and kind.isalpha() and kind.islower()):
        raise NoPrincipalError("the binding's principal is not a kind:id reference")
    if not isinstance(binding.mode, Mode):
        raise UnknownModeError("the binding has an unknown mode")
    reach = _normalize_reach(binding.reach)
    if not reach:
        raise NoReachError("the binding reaches no scope")
    if not isinstance(binding.access, Access):
        raise UnknownAccessError("the binding has an unknown access")

    write_mode = binding.mode if binding.write_mode is None else binding.write_mode
    if not isinstance(write_mode, Mode):
        raise UnknownModeError("the binding has an unknown write mode")
    if write_mode is Mode.PRIVILEGED and binding.mode is not Mode.PRIVILEGED:
        raise WriteExceedsReadError("the binding's write mode is wider than its mode")
    write_reach = reach
    if binding.write_reach is not None:
        write_reach = _normalize_reach(binding.write_reach)
        if any(scope not in reach for scope in write_reach):
            raise WriteExceedsReadError("the binding's write reach is outside its reach")
        # A write reach that was named and is empty says it may write and
        # names nowhere to. That is a mistake, not a READ.
        if not write_reach and binding.access is Access.READ_WRITE:
            raise NoReachError("the binding may write and names no scope to write")
    if binding.access is Access.READ:
        # What a READ binding says about writing is checked and then dropped.
        write_mode, write_reach = None, None
    return replace(
        binding, partition=partition, principal=principal, actor=actor,
        reach=reach, write_mode=write_mode, write_reach=write_reach,
        settings=_normalize_settings(binding.settings, extra),
    )


def _normalize_settings(settings: Mapping[str, str] | None, extra: tuple[str, ...]) -> Mapping[str, str]:
    given = dict(settings or {})
    for name, value in given.items():
        if name not in extra:
            raise UndeclaredSettingError(f"the binding carries setting {name!r}, which this store did not declare")
        if not isinstance(value, str) or "\x00" in value:
            raise UndeclaredSettingError(f"the value of setting {name!r} is not a string without a NUL byte")
    return MappingProxyType({name: given.get(name, "") for name in extra})


def _normalize_reach(scopes) -> tuple[str, ...]:
    if isinstance(scopes, str):
        raise InvalidReachError("a reach is a sequence of scopes, not one string")
    reach: list[str] = []
    for scope in scopes or ():
        if not isinstance(scope, str) or not scope or scope != scope.strip() or "," in scope:
            raise InvalidReachError("a scope in the binding's reach is empty, padded or contains a comma")
        if scope not in reach:
            reach.append(scope)
    return tuple(reach)
