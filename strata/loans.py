"""命名兼容入口：借阅服务的主实现位于 :mod:`strata.delivery.loans`。"""

from strata.delivery.loans import (  # noqa: F401
    AliasedCode,
    AmbiguousStatusCode,
    Loans,
    expired_error,
    revoked_error,
    unknown_credential,
)


class LoanService(Loans):
    """Loans 的近义类名。"""
