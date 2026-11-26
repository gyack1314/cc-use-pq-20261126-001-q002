"""命名兼容入口。"""

from strata.delivery.loans import Loans  # noqa: F401


class Borrowing(Loans):
    pass
