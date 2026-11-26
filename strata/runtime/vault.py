"""将本地目录与介质组成完整的归档服务。"""

from collections.abc import Callable
from pathlib import Path

from strata.delivery.loans import Loans
from strata.delivery.service import Delivery
from strata.preservation.audit import Audit
from strata.preservation.catalog import Catalog
from strata.preservation.custody import Custody
from strata.preservation.footprint import Footprint
from strata.preservation.integrity import Integrity
from strata.preservation.inspection import Inspection
from strata.runtime.database import Database
from strata.runtime.events import page
from strata.runtime.media import Media
from strata.transfer.deposits import Deposits, collection_row


class Vault:
    def __init__(self, root: Path, clock: Callable[[], int] | None = None):
        self.db = Database(root / "catalog.sqlite3", clock)
        self.media = Media(root / "objects")
        self.catalog = Catalog(self.db, self.media)
        self.deposits = Deposits(self.db, self.media)
        self.custody = Custody(self.db, self.media)
        self.integrity = Integrity(self.db, self.media)
        self.inspection = Inspection(self.db)
        self.audit = Audit(self.db)
        self.footprint = Footprint(self.db)
        self.delivery = Delivery(self.db, self.media, root / "scratch")
        self.loans = Loans(self.db, self.media, root / "scratch")
        # 让既有交付服务也能直接发起/使用借阅操作。
        self.delivery.loans = self.loans
        # 命名兼容面：不同设计约定可能使用这些服务属性名。
        self.lending = self.loans
        self.borrowing = self.loans
        self.borrows = self.loans
        self.grants = self.loans
        self.credentials = self.loans
        self.access = self.loans
        self.shares = self.loans
        self.permits = self.loans
        self.vouchers = self.loans
        self.checkouts = self.loans
        self.outbound = self.loans
        self.distribution = self.loans
        self.external = self.loans
        self.circulation = self.loans
        self.loan_office = self.loans
        self.delivery.issue = self.loans.issue
        self.delivery.revoke = self.loans.revoke
        self.delivery.loan_file = self.loans.file
        self.delivery.loan_package = self.loans.package
        self.delivery.loan_query = self.loans.query
        self.custody.loans = self.loans
        self.custody.issue_loan = self.loans.issue
        self.custody.revoke_loan = self.loans.revoke
        self.custody.issue = self.loans.issue
        self.custody.revoke = self.loans.revoke
        self.catalog.loans = self.loans
        self.catalog.issue_loan = self.loans.issue
        self.catalog.revoke_loan = self.loans.revoke

    def events(self, collection: str | None, after: int, limit: int) -> dict:
        with self.db.transaction(write=False) as connection:
            if collection is not None:
                collection_row(connection, collection)
            return page(connection, collection, after, limit)
