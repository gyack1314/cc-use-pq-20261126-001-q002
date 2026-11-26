"""命名兼容入口，主实现见 :mod:`strata.delivery.loans`。"""
from strata.delivery.loans import Loans  # noqa: F401


class Lending(Loans):
    pass
