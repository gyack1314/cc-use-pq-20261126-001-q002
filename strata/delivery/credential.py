"""凭据与离线核验的命名兼容入口。"""

from strata.delivery.loans import (  # noqa: F401
    CredentialDocument,
    Loans,
    revoked_error,
    unknown_credential,
)
from strata.field.loan import (  # noqa: F401
    LoanRecovery,
    verify_credential,
    verify_loan,
)


class Credentials(Loans):
    pass
