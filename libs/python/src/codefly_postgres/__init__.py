"""Row-confined, transaction-scoped access to a Codefly Postgres service."""

from .binding import Access, Binding, Mode, Roles, access_roles
from .errors import (
    InvalidReachError,
    MaintenanceNotQualifiedError,
    ModeNotGrantedError,
    NestedTransactionError,
    NoBindingError,
    NoPartitionError,
    NoPrincipalError,
    NoReachError,
    ReadOnlyError,
    TransactionAbortedError,
    TransactionClosedError,
    TransactionControlError,
    UnauthenticatedError,
    UndeclaredSettingError,
    UnauthorizedError,
    UnknownAccessError,
    UnknownModeError,
    WriteExceedsReadError,
)
from .maintenance import Maintenance, open_maintenance
from .pool import open_pool
from .retry import RetryPolicy, retry
from .sqlstate import (
    is_check_violation,
    is_deadlock_detected,
    is_foreign_key_violation,
    is_insufficient_privilege,
    is_not_null_violation,
    is_retryable,
    is_serialization_failure,
    is_unique_violation,
    sqlstate,
)
from .store import (
    Capability,
    ReadTx,
    Settings,
    Store,
    TransactionInfo,
    TransactionResult,
    TransactionTracer,
    WriteTx,
    open_store,
)

__all__ = [
    "Access", "Binding", "Capability", "InvalidReachError", "Maintenance", "MaintenanceNotQualifiedError", "Mode", "ModeNotGrantedError",
    "NestedTransactionError", "NoBindingError", "NoPartitionError", "NoPrincipalError", "NoReachError",
    "ReadOnlyError", "ReadTx", "RetryPolicy", "Roles", "Settings", "Store", "TransactionAbortedError",
    "TransactionClosedError", "TransactionControlError",
    "TransactionInfo", "TransactionResult", "TransactionTracer", "UnauthenticatedError", "UndeclaredSettingError",
    "UnauthorizedError", "UnknownAccessError", "UnknownModeError", "WriteExceedsReadError", "WriteTx",
    "access_roles", "is_check_violation", "is_deadlock_detected", "is_foreign_key_violation",
    "is_insufficient_privilege", "is_not_null_violation", "is_retryable", "is_serialization_failure",
    "is_unique_violation", "open_maintenance", "open_pool", "open_store", "retry", "sqlstate",
]
