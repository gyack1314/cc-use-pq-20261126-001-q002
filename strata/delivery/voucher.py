"""命名兼容入口：核验凭证（voucher）。"""

from strata.field.loan import (  # noqa: F401
    LoanRecovery,
    verify_loan as verify_voucher,
)
from strata.delivery.loans import CredentialDocument  # noqa: F401
