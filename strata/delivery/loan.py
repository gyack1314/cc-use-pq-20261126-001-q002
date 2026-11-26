"""单数命名兼容入口。"""

from strata.delivery.loans import Loans  # noqa: F401


class Loan(Loans):
    """Loans 的近义类名。"""
