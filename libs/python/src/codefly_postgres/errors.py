"""The refusals of this package. Each is raised before a connection is acquired
unless it says otherwise, and the two bases map to "who are you" and "you may
not"."""


class UnauthenticatedError(Exception):
    """Nothing verified says who the caller is."""


class UnauthorizedError(Exception):
    """The caller is known and may not do this."""


class NoBindingError(UnauthenticatedError):
    """Nothing verified is bound to this call."""


class NoPartitionError(UnauthenticatedError):
    """The binding names no partition."""


class NoPrincipalError(UnauthenticatedError):
    """The binding names no principal, or not as ``kind:id``."""


class UnknownModeError(UnauthorizedError):
    """The binding's mode is not one this package defines."""


class UnknownAccessError(UnauthorizedError):
    """The binding's access is not one this package defines. A binding nobody
    decided may write does not write."""


class NoReachError(UnauthorizedError):
    """The binding reaches no scope. It reaches nothing, never everything."""


class InvalidReachError(UnauthorizedError):
    """A scope in the reach is empty, padded or contains a comma."""


class UndeclaredSettingError(UnauthorizedError):
    """The binding carries a setting the Store's ``Settings.extra`` does not
    declare, or a value that contains a NUL byte."""


class ModeNotGrantedError(UnauthorizedError):
    """This store has no role for the mode and the access, or the pool's login
    may not assume it. Raised by the database's refusal as well."""


class ReadOnlyError(UnauthorizedError):
    """The binding may not write."""


class WriteExceedsReadError(UnauthorizedError):
    """The binding would write where it may not read."""


class MaintenanceNotQualifiedError(UnauthorizedError):
    """A maintenance transaction was refused: its login may not assume the
    application role, that role can log in, or one of the two could set row
    security aside (a superuser, BYPASSRLS, the database's owner)."""


class NestedTransactionError(Exception):
    """A transaction was opened inside another transaction of the same store,
    which was built with ``reject_nested=True``. Pass the open ``ReadTx`` or
    ``WriteTx`` instead."""


class TransactionAbortedError(Exception):
    """The callback returned normally after a statement had failed, without
    undoing it in a savepoint. The database rolled the transaction back, and
    nothing it wrote was kept."""


class TransactionClosedError(Exception):
    """A ReadTx or WriteTx was used after its callback returned. Its connection
    is back in the pool and may already serve another caller."""


class TransactionControlError(Exception):
    """A statement would end the scoped transaction, change its role, or
    leave a temporary table behind on the pooled connection."""
