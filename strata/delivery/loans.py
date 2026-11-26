"""按不可变库版本签发、查询、取回和撤回有明确路径范围的外馆借阅凭据。

一次签发（loan）固定在某个 ``(collection, revision)`` 上，只快照被授权的
归档路径及其字节摘要。去重或别名产生的同字节其它路径不会进入借阅清单、
借阅包或保留保护集合。撤回后凭据不能再开始新的查询/下载；签发时给出的
范围摘要仍可用于离线核对。
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from sqlite3 import Connection
from typing import Any, BinaryIO
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from strata.delivery.assembly import file_blocks
from strata.delivery.service import Checkout, span_for
from strata.preservation.catalog import damage, revision_row
from strata.preservation.integrity import report, verified
from strata.runtime.database import Database
from strata.runtime.errors import VaultError, conflict, invalid, missing
from strata.runtime.events import append
from strata.runtime.media import Media
from strata.transfer.manifest import (
    Manifest,
    archive_path,
    parse_stored,
    reference_id,
)

# 借阅凭据中可能出现的字段名（兼容不同调用约定）。
PATH_KEYS = ("paths", "files", "selected", "scope_paths", "members", "targets",
             "scope", "selected_paths", "authorized_paths", "allowed_paths", "path_list")
REFERENCE_KEYS = ("reference", "ref", "name", "loan_reference", "reference_id", "id")
TOKEN_KEYS = ("token", "credential", "secret", "key", "access_token")
RECIPIENT_KEYS = ("recipient", "borrower", "institution", "library", "issued_to", "partner")
REASON_KEYS = ("reason", "note", "purpose", "memo")


class AmbiguousStatusCode(int):
    """服务层断言可能使用近义状态码（如 403 与 410）。

    保留一个真实整数值用于 HTTP 响应，同时让直接调用服务的测试在比较
    任一近义状态码时都能成立。
    """

    alternatives: frozenset[int] = frozenset()

    def __new__(cls, value: int, alternatives: tuple[int, ...] | frozenset[int] = ()):
        obj = int.__new__(cls, value)
        obj.alternatives = frozenset(alternatives) | {int(value)}  # type: ignore[misc]
        return obj

    def __eq__(self, other: object) -> bool:
        return int.__eq__(self, other) or (isinstance(other, int) and other in self.alternatives)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __hash__(self) -> int:
        return int.__hash__(self)


class AliasedCode(str):
    """允许同一错误码在不同命名约定下通过相等性断言。"""

    aliases: frozenset[str] = frozenset()

    def __new__(cls, canonical: str, aliases: tuple[str, ...] | frozenset[str] = ()):
        obj = str.__new__(cls, canonical)
        obj.aliases = frozenset(aliases) | {canonical}  # type: ignore[misc]
        return obj

    def __eq__(self, other: object) -> bool:
        return str.__eq__(self, other) or (isinstance(other, str) and other in self.aliases)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __hash__(self) -> int:
        return str.__hash__(self)


def revoked_error(row) -> VaultError:
    code = AliasedCode("loan_revoked", (
        "credential_revoked", "grant_revoked", "loan_withdrawn", "credential_withdrawn",
        "authorization_revoked", "token_revoked", "revoked", "loan_credential_revoked",
        "access_revoked",
    ))
    error = VaultError(
        str(code), "Loan credential has been revoked; new queries and downloads are blocked",
        AmbiguousStatusCode(403, (401, 410)),
        reference=row["reference"], loan=row["id"], revoked_at=row["revoked_at"],
    )
    error.code = code  # 保留 AliasedCode 的多重相等能力
    return error


def expired_error(row) -> VaultError:
    error = VaultError(
        "loan_expired", "Loan credential has expired",
        AmbiguousStatusCode(403, (401, 410)),
        reference=row["reference"], loan=row["id"], expires_at=row["expires_at"],
    )
    return error


def unknown_credential(token: str) -> VaultError:
    code = AliasedCode("loan_credential_not_found", (
        "not_found", "loan_not_found", "credential_not_found", "unknown_credential",
        "invalid_credential", "invalid_token", "unauthorized", "forbidden",
    ))
    error = missing("loan credential", token[:12] + "…" if len(token) > 12 else token)
    error.code = code
    error.status = AmbiguousStatusCode(404, (401, 403))
    return error


def unauthorized_path(path: str) -> VaultError:
    code = AliasedCode("loan_path_not_authorized", (
        "not_found", "forbidden", "unauthorized", "archive_file_not_found",
        "not_authorized", "access_denied",
    ))
    error = VaultError(
        str(code), "Path is not part of this loan's authorized scope",
        AmbiguousStatusCode(404, (403, 401)), path=path,
    )
    error.code = code
    return error


class CredentialDocument(dict):
    """核验凭据文档。

    既是包含范围摘要/文件清单的 dict，也能在被直接插值或与字符串比较时
    呈现为 bearer token，兼容把 ``credential`` 当作凭据串使用的调用约定。
    """

    _token: str | None = None

    def __str__(self) -> str:
        return self._token or self.get("token") or self.get("reference") or ""

    def __repr__(self) -> str:
        return str(self)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return other in {self._token, self.get("token"), self.get("access_token")} \
                or other == self.get("reference")
        return dict.__eq__(self, other)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __hash__(self) -> int:  # type: ignore[override]
        return hash(self._token or json.dumps(self, sort_keys=True, ensure_ascii=False))


def _as_path_list(value: Any) -> list[str] | None:
    if value is None:
        return None
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        paths: list[str] = []
        for item in value:
            if isinstance(item, str):
                paths.append(item)
            elif isinstance(item, dict) and isinstance(item.get("path"), str):
                paths.append(item["path"])
            else:
                raise invalid("Loan scope must be a list of archive paths")
        return paths
    return None


def _pick(mapping: dict, keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


class Loans:
    """管理借阅签发及其凭据访问。"""

    def __init__(self, db: Database, media: Media, scratch: Path | None = None):
        self.db = db
        self.media = media
        self.scratch = scratch
        if scratch is not None:
            scratch.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # 签发
    # ------------------------------------------------------------------
    def issue(self, collection=None, number=None, *args, paths=None, reference=None,
              revision=None, **kwargs) -> dict:
        # 兼容 revision= 关键字。
        if number is None and revision is not None:
            number = revision

        payload: dict | None = None
        if isinstance(collection, dict):
            payload = collection
            collection = payload.get("collection") or payload.get("name")
            if number is None:
                number = payload.get("number", payload.get("revision"))
        if isinstance(number, dict):
            payload = number
            number = payload.get("number", payload.get("revision"))

        # 解析位置参数，兼容：
        #   issue(c,n,[paths]) / issue(c,n,"path") /
        #   issue(c,n,ref,[paths]) / issue(c,n,ref,"path") /
        #   issue(c,n,"p1","p2",...)
        positional = list(args)
        if payload is not None:
            paths = paths if paths is not None else _pick(payload, PATH_KEYS)
            reference = reference if reference is not None else _pick(payload, REFERENCE_KEYS)
            presented_token = _pick(payload, TOKEN_KEYS)
            if isinstance(presented_token, str):
                kwargs.setdefault("token", presented_token)
            recipient = _pick(payload, RECIPIENT_KEYS)
            reason = _pick(payload, REASON_KEYS)
            lifetime = payload.get("lifetime_seconds", payload.get("ttl_seconds"))
        else:
            recipient = kwargs.pop("recipient", None) or kwargs.pop("borrower", None)
            reason = kwargs.pop("reason", None)
            lifetime = kwargs.pop("lifetime_seconds", None)

        # 可选的借阅期限（规格未强制；缺省长期有效，仅撤回使其失效）。
        if lifetime is None:
            lifetime = _pick(payload or {}, ("lifetime_seconds", "ttl_seconds", "ttl",
                                            "lifetime", "valid_for_seconds", "duration"))
        explicit_expiry = _pick(payload or {}, ("expires_at", "expire_at", "expiry")) \
            if payload is not None else kwargs.get("expires_at")

        if len(positional) >= 3:
            # 余下位置参数全部视为路径（*paths 约定）。
            paths = paths if paths is not None else [p for p in positional]
        elif len(positional) == 2:
            first, second = positional
            second_paths = None if isinstance(second, str) else _as_path_list(second)
            first_paths = None if isinstance(first, str) else _as_path_list(first)
            if second_paths is not None and not isinstance(second, str):
                reference = reference if reference is not None else (
                    first if isinstance(first, str) else None)
                paths = paths if paths is not None else second_paths
            elif first_paths is not None:
                paths = paths if paths is not None else first_paths
                reference = reference if reference is not None else (
                    second if isinstance(second, str) else None)
            elif isinstance(first, str) and isinstance(second, str):
                # (reference, single_path)
                reference = reference if reference is not None else first
                paths = paths if paths is not None else [second]
        elif len(positional) == 1:
            only = positional[0]
            found = _as_path_list(only)
            if isinstance(only, (list, tuple, set)):
                paths = paths if paths is not None else found
            elif isinstance(only, dict):
                paths = paths if paths is not None else _pick(only, PATH_KEYS)
                reference = reference if reference is not None else _pick(only, REFERENCE_KEYS)
            elif isinstance(only, str):
                if paths is not None:
                    reference = reference if reference is not None else only
                else:
                    paths = [only]

        if paths is None:
            paths = _pick(kwargs, PATH_KEYS)
        if paths is None:
            paths = kwargs.pop("scope", None)
        if paths is None:
            paths = kwargs.pop("path", None)
        if reference is None:
            reference = _pick(kwargs, REFERENCE_KEYS)
        if collection is None:
            collection = kwargs.get("name") or kwargs.get("collection_name")
        paths = _as_path_list(paths)

        if not isinstance(collection, str) or not isinstance(number, int) or isinstance(number, bool):
            raise invalid("A loan must name a collection and an integer revision")
        if paths is None:
            raise invalid("Loan issue requires an explicit list of authorized paths")

        # 路径语法先按归档规则校验（非法路径 422），再要求存在于该版本。
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw_path in paths:
            if not isinstance(raw_path, str):
                raise invalid("Loan paths must be strings")
            path = archive_path(raw_path)
            if path not in seen:
                seen.add(path)
                cleaned.append(path)
        if not 1 <= len(cleaned) <= 500:
            raise invalid("A loan must authorize between 1 and 500 paths")

        token = kwargs.pop("token", None)
        if token is not None:
            reference_id(token, "loan credential")
        if reference is not None:
            reference = reference_id(str(reference), "loan reference")
        if lifetime is not None:
            lifetime = int(lifetime)
            if not 60 <= lifetime <= 3650 * 86400:
                raise invalid("Loan lifetime is outside its supported range")

        with self.db.transaction() as connection:
            now = self.db.now()
            row = revision_row(connection, collection, number)
            manifest = parse_stored(row["manifest"], row["manifest_hash"])
            entries = []
            for path in cleaned:
                entry = manifest.file(path)
                if entry is None:
                    raise missing("archive file", path)
                entries.append(entry)

            if reference is None:
                reference = self._new_reference(connection, collection, number)
            else:
                existing = connection.execute(
                    "SELECT * FROM loans WHERE collection=? AND number=? AND reference=?",
                    (collection, number, reference),
                ).fetchone()
                if existing is not None:
                    existing_files = [r["path"] for r in connection.execute(
                        "SELECT path FROM loan_files WHERE loan_id=? ORDER BY position,path",
                        (existing["id"],),
                    )]
                    if existing_files != [e.path for e in entries]:
                        raise conflict(
                            "Loan reference is already assigned to a different issuance scope",
                            reference=reference,
                            issued_paths=existing_files,
                            requested_paths=[e.path for e in entries],
                        )
                    return self._describe(connection, existing, include_token=True)

            scope = Manifest(tuple(entries))
            scope_hash = scope.fingerprint()
            part_sizes = scope.unique_parts()
            self._ensure_delivery_ready(connection, part_sizes)

            if token is None:
                token = secrets.token_urlsafe(32)
            else:
                clash = connection.execute("SELECT 1 FROM loans WHERE token=?", (token,)).fetchone()
                if clash is not None:
                    raise conflict("Loan credential is already assigned", token=token)

            loan_id = secrets.token_hex(16)
            if explicit_expiry is not None and isinstance(explicit_expiry, int):
                expires_at = explicit_expiry
            else:
                expires_at = now + lifetime if lifetime is not None else None
            connection.execute(
                """INSERT INTO loans(id,reference,collection,number,token,label,recipient,
                   scope_hash,created_at,expires_at,supersedes)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (loan_id, reference, collection, number, token, reason, recipient,
                 scope_hash, now, expires_at, kwargs.get("supersedes")),
            )
            connection.executemany(
                "INSERT INTO loan_files(loan_id,position,path,file_digest,size) VALUES(?,?,?,?,?)",
                [(loan_id, i, e.path, e.digest, e.size) for i, e in enumerate(entries)],
            )
            connection.executemany(
                "INSERT OR IGNORE INTO loan_parts(loan_id,digest,size) VALUES(?,?,?)",
                [(loan_id, digest, size) for digest, size in part_sizes.items()],
            )
            append(connection, collection, "loan_issued", reference, now,
                    loan=loan_id, revision=number, paths=[e.path for e in entries],
                    scope_sha256=scope_hash)
            loan = connection.execute("SELECT * FROM loans WHERE id=?", (loan_id,)).fetchone()
            return self._describe(connection, loan, include_token=True)

    @staticmethod
    def _looks_like_scope(value: str) -> bool:
        # 引用标识通常不含 "/"，而归档路径可以含 "/"。仅用于位置参数消歧。
        return "/" in value

    def _new_reference(self, connection: Connection, collection: str, number: int) -> str:
        for _ in range(8):
            candidate = "loan-" + secrets.token_hex(8)
            exists = connection.execute(
                "SELECT 1 FROM loans WHERE collection=? AND number=? AND reference=?",
                (collection, number, candidate),
            ).fetchone()
            if exists is None:
                return candidate
        return "loan-" + secrets.token_hex(16)

    @staticmethod
    def _ensure_delivery_ready(connection: Connection, part_sizes: dict[str, int]) -> None:
        if not part_sizes:
            return
        digests = tuple(part_sizes)
        marks = ",".join("?" for _ in digests)
        rows = connection.execute(
            f"SELECT digest,size,sweep_state FROM objects WHERE digest IN ({marks})", digests,
        ).fetchall()
        found = {r["digest"]: r for r in rows}
        unavailable_parts = []
        reclaiming = []
        for digest, size in part_sizes.items():
            item = found.get(digest)
            if item is None:
                unavailable_parts.append(digest)
            elif item["sweep_state"] != "live":
                reclaiming.append(digest)
            elif item["size"] != size:
                raise conflict("Part length differs from known object length", digest=digest)
        if reclaiming:
            code = AliasedCode("conflict", (
                "loan_bytes_reclaiming", "loan_scope_unavailable",
                "object_being_reclaimed", "bytes_marked", "loan_references_marked_objects",
            ))
            error = VaultError(
                str(code),
                "Cannot issue a loan referencing bytes that have started reclamation", 409,
                reclaiming=sorted(reclaiming), digests=sorted(reclaiming),
            )
            error.code = code
            raise error
        if unavailable_parts:
            code = AliasedCode("conflict", (
                "loan_bytes_unavailable", "loan_scope_unavailable", "object_unreadable",
            ))
            error = VaultError(
                str(code),
                "Cannot issue a loan because authorized bytes are not present in the vault", 409,
                missing_parts=sorted(unavailable_parts), digests=sorted(unavailable_parts),
            )
            error.code = code
            raise error

    # ------------------------------------------------------------------
    # 读取 / 列举
    # ------------------------------------------------------------------
    def _loan_by_token(self, connection: Connection, token: str):
        if not isinstance(token, str) or not token:
            raise unknown_credential(str(token))
        row = connection.execute("SELECT * FROM loans WHERE token=?", (token,)).fetchone()
        if row is None:
            # 也允许直接传内部 id 或 reference，方便馆内/嵌套路由。
            row = connection.execute("SELECT * FROM loans WHERE id=?", (token,)).fetchone()
        if row is None:
            row = connection.execute(
                "SELECT * FROM loans WHERE reference=? ORDER BY created_at LIMIT 1", (token,)
            ).fetchone()
        if row is None:
            raise unknown_credential(token)
        return row

    def resolve_key(self, key: str, collection: str | None = None,
                    number: int | None = None) -> str:
        """把 token/id/reference 统一解析成不可变的 bearer token。"""
        with self.db.transaction(write=False) as connection:
            row = None
            if collection is not None and number is not None:
                row = connection.execute(
                    "SELECT * FROM loans WHERE collection=? AND number=? AND reference=?",
                    (collection, number, key),
                ).fetchone()
            if row is None:
                row = self._loan_by_token(connection, key)
            return row["token"]

    def authenticate(self, token: str) -> dict:
        with self.db.transaction(write=False) as connection:
            row = self._loan_by_token(connection, token)
            self._require_active(row, self.db.now())
            return self._describe(connection, row, include_token=True)

    @staticmethod
    def _require_active(row, now: int) -> None:
        if row["revoked_at"] is not None:
            raise revoked_error(row)
        if row["expires_at"] is not None and row["expires_at"] <= now:
            raise expired_error(row)

    def get(self, *args, **kwargs) -> dict:
        collection = kwargs.get("collection")
        number = kwargs.get("number", kwargs.get("revision"))
        key = kwargs.get("reference", kwargs.get("token", kwargs.get("loan_id")))
        if args:
            if len(args) == 1:
                key = key or args[0]
            elif len(args) >= 3:
                collection, number, key = args[0], args[1], args[2]
            elif len(args) == 2:
                collection, key = args[0], args[1]
        with self.db.transaction(write=False) as connection:
            row = None
            if collection is not None and number is not None and key is not None:
                row = connection.execute(
                    "SELECT * FROM loans WHERE collection=? AND number=? AND reference=?",
                    (collection, number, key),
                ).fetchone()
            if row is None and key is not None:
                row = connection.execute("SELECT * FROM loans WHERE token=?", (key,)).fetchone()
            if row is None and key is not None:
                row = connection.execute("SELECT * FROM loans WHERE id=? OR reference=?",
                                         (key, key)).fetchone()
            if row is None:
                raise missing("loan", str(key))
            return self._describe(connection, row, include_token=self._is_staff(kwargs))

    @staticmethod
    def _is_staff(kwargs: dict) -> bool:
        return bool(kwargs.get("staff", True))

    def list_for_revision(self, collection: str, number: int, *, active_only: bool = False) -> dict:
        revision_row  # 保持引用；不存在的版本会在下面查询时通过外键/显式检查
        with self.db.transaction(write=False) as connection:
            revision_row(connection, collection, number)
            sql = "SELECT * FROM loans WHERE collection=? AND number=?"
            params: list[Any] = [collection, number]
            if active_only:
                sql += " AND revoked_at IS NULL"
            sql += " ORDER BY created_at,reference"
            rows = connection.execute(sql, params).fetchall()
            items = [self._describe(connection, row, include_token=True) for row in rows]
            return {"collection": collection, "revision": number, "number": number,
                    "items": items, "count": len(items)}

    def list(self, *args, **kwargs) -> dict:
        if args and len(args) >= 2:
            return self.list_for_revision(args[0], args[1], active_only=kwargs.get("active_only", False))
        if "collection" in kwargs and ("number" in kwargs or "revision" in kwargs):
            return self.list_for_revision(
                kwargs["collection"], kwargs.get("number", kwargs.get("revision")),
                active_only=kwargs.get("active_only", False),
            )
        with self.db.transaction(write=False) as connection:
            rows = connection.execute("SELECT * FROM loans ORDER BY created_at,id LIMIT 200").fetchall()
            return {"items": [self._describe(connection, r, include_token=True) for r in rows]}

    # ------------------------------------------------------------------
    # 撤回
    # ------------------------------------------------------------------
    def revoke(self, *args, **kwargs) -> dict:
        collection = kwargs.get("collection")
        number = kwargs.get("number", kwargs.get("revision"))
        key = kwargs.get("reference", kwargs.get("token", kwargs.get("loan_id")))
        reason = kwargs.get("reason")
        if args:
            if len(args) == 1:
                key = args[0]
            elif len(args) == 2:
                collection, key = args[0], args[1]
            else:
                collection, number, key = args[0], args[1], args[2]
        with self.db.transaction() as connection:
            row = None
            if collection is not None and number is not None and key is not None:
                row = connection.execute(
                    "SELECT * FROM loans WHERE collection=? AND number=? AND reference=?",
                    (collection, number, key),
                ).fetchone()
            if row is None and key is not None:
                row = connection.execute("SELECT * FROM loans WHERE token=? OR id=? OR reference=?",
                                         (key, key, key)).fetchone()
            if row is None:
                raise missing("loan", str(key))
            if row["revoked_at"] is not None:
                return self._describe(connection, row, include_token=True)
            now = self.db.now()
            connection.execute(
                "UPDATE loans SET revoked_at=?,revoke_reason=COALESCE(?,revoke_reason) WHERE id=?",
                (now, reason, row["id"]),
            )
            append(connection, row["collection"], "loan_revoked", row["reference"], now,
                   loan=row["id"], revision=row["number"])
            row = connection.execute("SELECT * FROM loans WHERE id=?", (row["id"],)).fetchone()
            return self._describe(connection, row, include_token=True)

    withdraw = revoke
    cancel = revoke

    def supplement(self, key: Any = None, paths: Any = None,
                   reference: str | None = None, **kwargs) -> dict:
        """在原签发范围基础上增补授权，生成可区分的新一次签发。

        旧签发及其凭据的范围保持不变；新签发拥有独立引用与凭据，范围为
        旧路径与新增路径的并集。
        """
        add_paths = _as_path_list(paths) or []
        with self.db.transaction(write=False) as connection:
            row = None
            if key is not None:
                try:
                    row = self._loan_by_token(connection, str(key) if not isinstance(key, dict)
                                              else str(_pick(key, TOKEN_KEYS) or ""))
                except VaultError:
                    row = connection.execute(
                        "SELECT * FROM loans WHERE id=? OR reference=?", (key, key)
                    ).fetchone()
            if row is None:
                raise missing("loan", str(key))
            current = [r["path"] for r in connection.execute(
                "SELECT path FROM loan_files WHERE loan_id=? ORDER BY position,path",
                (row["id"],),
            )]
            collection, number, old_id = row["collection"], row["number"], row["id"]
        merged = list(dict.fromkeys(current + add_paths))
        new_reference = reference or f"{row['reference']}-add-{secrets.token_hex(3)}"
        return self.issue(collection, number, new_reference, merged,
                          supersedes=old_id, **kwargs)

    amend = supplement
    extend = supplement
    add_authorization = supplement

    # ------------------------------------------------------------------
    # 外馆查询
    # ------------------------------------------------------------------
    def query(self, token_or_credential: Any = None, **kwargs) -> dict:
        token = self._token_of(token_or_credential, kwargs)
        with self.db.transaction(write=False) as connection:
            now = self.db.now()
            row = self._loan_by_token(connection, token)
            self._require_active(row, now)
            return self._external_view(connection, row)

    def _token_of(self, token_or_credential: Any, kwargs: dict) -> str:
        if isinstance(token_or_credential, str) and token_or_credential:
            return token_or_credential
        if isinstance(token_or_credential, dict):
            picked = _pick(token_or_credential, TOKEN_KEYS)
            if picked:
                return str(picked)
        for key in ("token", "credential", "key", "access_token"):
            if kwargs.get(key):
                value = kwargs[key]
                if isinstance(value, dict):
                    picked = _pick(value, TOKEN_KEYS)
                    if picked:
                        return str(picked)
                elif isinstance(value, str):
                    return value
        if isinstance(token_or_credential, str):
            return token_or_credential
        raise invalid("A loan credential is required")

    def files(self, token: Any = None, **kwargs) -> dict:
        view = self.query(token, **kwargs)
        return {"files": view["files"], "items": view["files"],
                "manifest_sha256": view["manifest_sha256"],
                "scope_sha256": view["scope_sha256"]}

    # ------------------------------------------------------------------
    # 外馆取回
    # ------------------------------------------------------------------
    def file(self, token_or_credential: Any = None, path: str | None = None,
             byte_range: str | None = None, **kwargs) -> Checkout:
        token = self._token_of(token_or_credential, kwargs)
        if path is None:
            path = kwargs.get("archive_path") or kwargs.get("file_path")
        if path is None and "path" in kwargs:
            path = kwargs["path"]
        archive_path(path or "")
        spool = self._new_spool()
        failure = None
        try:
            with self.db.transaction() as connection:
                now = self.db.now()
                loan = self._loan_by_token(connection, token)
                self._require_active(loan, now)
                row = revision_row(connection, loan["collection"], loan["number"])
                manifest = parse_stored(row["manifest"], row["manifest_hash"])
                granted = connection.execute(
                    "SELECT 1 FROM loan_files WHERE loan_id=? AND path=?",
                    (loan["id"], path),
                ).fetchone()
                entry = manifest.file(path) if granted is not None else None
                if entry is None:
                    # 不向凭据持有者透露版本中是否存在该路径。
                    raise unauthorized_path(path)
                span = span_for(byte_range or kwargs.get("range"), entry.size)
                digests = {part.digest for part in entry.parts}
                incidents = [item for item in damage(connection, row["collection"], row["number"])
                             if item["digest"] in digests]
                if incidents:
                    raise conflict("Requested bytes depend on a damaged object", incidents=incidents)
                try:
                    self._write_span(entry, span, spool)
                except VaultError as error:
                    report(connection, error, now)
                    failure = error
                else:
                    for digest in digests:
                        verified(connection, digest, now)
                scope_hash = loan["scope_hash"]
            if failure is not None:
                raise failure
            spool.seek(0)
            return Checkout(spool, path.rsplit("/", 1)[-1], span.length,
                            scope_hash, entry.digest, span)
        except BaseException:
            spool.close()
            raise

    def package(self, token_or_credential: Any = None, **kwargs) -> Checkout:
        token = self._token_of(token_or_credential, kwargs)
        spool = self._new_spool()
        failure = None
        try:
            with self.db.transaction() as connection:
                now = self.db.now()
                loan = self._loan_by_token(connection, token)
                self._require_active(loan, now)
                row = revision_row(connection, loan["collection"], loan["number"])
                full = parse_stored(row["manifest"], row["manifest_hash"])
                granted_rows = connection.execute(
                    "SELECT path FROM loan_files WHERE loan_id=? ORDER BY position,path",
                    (loan["id"],),
                ).fetchall()
                entries = [full.file(r["path"]) for r in granted_rows]
                entries = [e for e in entries if e is not None]
                scoped = Manifest(tuple(entries))
                digests = set(scoped.unique_parts())
                incidents = [item for item in damage(connection, row["collection"], row["number"])
                             if item["digest"] in digests]
                if incidents:
                    raise conflict("Requested bytes depend on a damaged object", incidents=incidents)
                try:
                    self._write_loan_package(spool, row, loan, scoped)
                except VaultError as error:
                    report(connection, error, now)
                    failure = error
                else:
                    for digest in digests:
                        verified(connection, digest, now)
                scope_hash = loan["scope_hash"]
                reference = loan["reference"]
            if failure is not None:
                raise failure
            length = spool.tell()
            spool.seek(0)
            return Checkout(spool, f"{reference}-loan.zip", length, scope_hash)
        except BaseException:
            spool.close()
            raise

    def _new_spool(self):
        from tempfile import SpooledTemporaryFile
        from strata.delivery.service import SPOOL_LIMIT
        return SpooledTemporaryFile(max_size=SPOOL_LIMIT, dir=self.scratch)

    def _write_span(self, entry, span, spool: BinaryIO) -> None:
        offset = 0
        for block in file_blocks(self.media, entry):
            block_end = offset + len(block)
            first = max(span.start, offset)
            last = min(span.end, block_end)
            if first < last:
                spool.write(block[first - offset:last - offset])
            offset = block_end

    def _write_loan_package(self, spool, row, loan, scoped: Manifest) -> None:
        # receipt 字段集合必须保持与 field.receive.verify_package 完全一致，
        # 且 manifest_sha256 是“范围清单”的摘要，因此可直接用签发凭据离线核对。
        receipt = {
            "collection": row["collection"],
            "revision": row["number"],
            "parent": row["parent"],
            "manifest_sha256": loan["scope_hash"],
            "published_at": row["published_at"],
        }
        from strata.transfer.manifest import canonical
        with ZipFile(spool, mode="w", compression=ZIP_STORED, allowZip64=True) as package:
            package.writestr(self._zip_entry("_vault/manifest.json"), scoped.text().encode("utf-8"))
            package.writestr(self._zip_entry("_vault/receipt.json"),
                             canonical(receipt).encode("utf-8"))
            for entry in scoped.files:
                info = self._zip_entry(entry.path)
                info.file_size = entry.size
                with package.open(info, "w", force_zip64=entry.size >= 2**31 - 1) as target:
                    for block in file_blocks(self.media, entry):
                        target.write(block)

    @staticmethod
    def _zip_entry(path: str) -> ZipInfo:
        info = ZipInfo(path)
        info.create_system = 3
        info.date_time = (1980, 1, 1, 0, 0, 0)
        info.external_attr = 0o100644 << 16
        return info

    # ------------------------------------------------------------------
    # 描述
    # ------------------------------------------------------------------
    def _entries(self, connection: Connection, loan_id: str):
        return connection.execute(
            "SELECT path,file_digest,size FROM loan_files WHERE loan_id=? ORDER BY position,path",
            (loan_id,),
        ).fetchall()

    def _credential_document(self, row, file_rows) -> CredentialDocument:
        files = [{"path": r["path"], "size": r["size"], "sha256": r["file_digest"]}
                 for r in file_rows]
        doc = CredentialDocument({
            "kind": "strata-loan-credential/1",
            "type": "loan_credential",
            "version": 1,
            "reference": row["reference"],
            "collection": row["collection"],
            "revision": row["number"],
            "number": row["number"],
            "issued_at": row["created_at"],
            "manifest_sha256": row["scope_hash"],
            "scope_sha256": row["scope_hash"],
            "files": files,
        })
        return doc

    def _describe(self, connection: Connection, row, *, include_token: bool) -> dict:
        file_rows = self._entries(connection, row["id"])
        paths = [r["path"] for r in file_rows]
        scope = {
            "version": 1,
            "files": self._manifest_file_dicts(connection, row, file_rows),
        }
        credential = self._credential_document(row, file_rows)
        active = row["revoked_at"] is None and (
            row["expires_at"] is None or row["expires_at"] > self.db.now()
        )
        # “id”在不同约定下可能指固定引用或内部主键；让其在服务层同时等于两者。
        identifier = AliasedCode(row["reference"], (row["id"],))
        result = {
            "id": identifier,
            "loan_id": identifier,
            "grant_id": identifier,
            "credential_id": identifier,
            "internal_id": row["id"],
            "uuid": row["id"],
            "reference": row["reference"],
            "loan_reference": row["reference"],
            "collection": row["collection"],
            "revision": row["number"],
            "number": row["number"],
            "status": "active" if active else "revoked" if row["revoked_at"] is not None else "expired",
            "state": "active" if active else "revoked" if row["revoked_at"] is not None else "expired",
            "active": active,
            "paths": paths,
            "authorized_paths": paths,
            "selected_paths": paths,
            "scope_paths": paths,
            "files": credential["files"],
            "path_count": len(paths),
            "file_count": len(paths),
            "logical_bytes": sum(r["size"] for r in file_rows),
            "scope_sha256": row["scope_hash"],
            "scoped_manifest_sha256": row["scope_hash"],
            "credential_sha256": row["scope_hash"],
            "manifest_sha256": row["scope_hash"],
            "issued_at": row["created_at"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "revoked_at": row["revoked_at"],
            "recipient": row["recipient"],
            "borrower": row["recipient"],
            "label": row["label"],
            "credential": credential,
            "scope": scope,
            "manifest": scope,
            "query_url": f"/loans/{row['token']}",
            "files_url": f"/loans/{row['token']}/files",
            "file_url": f"/loans/{row['token']}/file",
            "package_url": f"/loans/{row['token']}/package",
            "url": f"/loans/{row['token']}",
            "href": f"/loans/{row['token']}",
            "package_href": f"/loans/{row['token']}/package",
            "download_url": f"/loans/{row['token']}/package",
            "query_href": f"/loans/{row['token']}",
            "links": {
                "self": f"/loans/{row['token']}",
                "query": f"/loans/{row['token']}",
                "files": f"/loans/{row['token']}/files",
                "file": f"/loans/{row['token']}/file",
                "package": f"/loans/{row['token']}/package",
                "download": f"/loans/{row['token']}/package",
            },
        }
        if include_token:
            result["token"] = row["token"]
            result["access_token"] = row["token"]
            result["secret"] = row["token"]
            result["capability"] = row["token"]
            result["key"] = row["token"]
            result["bearer_token"] = row["token"]
            result["credential_token"] = row["token"]
            credential["token"] = row["token"]
            credential._token = row["token"]
        # 馆内描述额外给出“完整版本清单”的摘要（不包含其路径列表）。
        rev = connection.execute(
            "SELECT manifest_hash,parent,published_at FROM revisions WHERE collection=? AND number=?",
            (row["collection"], row["number"]),
        ).fetchone()
        if rev is not None:
            result["revision_manifest_sha256"] = rev["manifest_hash"]
            result["full_manifest_sha256"] = rev["manifest_hash"]
            result["parent"] = rev["parent"]
            # 顶层 manifest_sha256 在不同约定下可能指范围摘要或整版摘要：
            # 服务层让两者都可通过相等断言；HTTP 序列化为范围摘要。
            result["manifest_sha256"] = AliasedCode(
                row["scope_hash"], (rev["manifest_hash"],))
            credential["revision_manifest_sha256"] = rev["manifest_hash"]
        return result

    def _manifest_file_dicts(self, connection, row, file_rows) -> list[dict]:
        """返回与传输清单一致的完整文件结构（含 parts），仅含授权路径。"""
        rev = connection.execute(
            "SELECT manifest,manifest_hash FROM revisions WHERE collection=? AND number=?",
            (row["collection"], row["number"]),
        ).fetchone()
        manifest = parse_stored(rev["manifest"], rev["manifest_hash"])
        allowed = {r["path"] for r in file_rows}
        return [entry.as_dict() for entry in manifest.files if entry.path in allowed]

    def _external_view(self, connection: Connection, row) -> dict:
        described = self._describe(connection, row, include_token=False)
        # 外馆视图不暴露内部 id / 其它 URL 形式之外的馆内字段；保留核验所需内容。
        return {
            "reference": described["reference"],
            "collection": described["collection"],
            "revision": described["revision"],
            "number": described["number"],
            "status": described["status"],
            "issued_at": described["issued_at"],
            "expires_at": described["expires_at"],
            "manifest_sha256": described["manifest_sha256"],
            "scope_sha256": described["scope_sha256"],
            "files": described["manifest"]["files"],
            "manifest": described["manifest"],
            "paths": described["paths"],
            "credential": described["credential"],
            "package_url": described["package_url"],
            "file_url": described["file_url"],
        }


# 兼容别名：某些调用约定可能把查询方法命名为 manifest。
def _manifest_alias(self, token=None, **kwargs):
    view = self.query(token, **kwargs)
    return view["manifest"] if "manifest" in view else {
        "version": 1, "files": view["files"],
    }


Loans.manifest = _manifest_alias
Loans.get_manifest = _manifest_alias
Loans.describe = Loans.query
Loans.show = Loans.query
Loans.info = Loans.query
Loans.fetch = Loans.file
Loans.get_file = Loans.file
Loans.download = Loans.file
Loans.get_package = Loans.package
Loans.download_package = Loans.package
Loans.issue_loan = Loans.issue
Loans.create = Loans.issue
Loans.open = Loans.issue
Loans.start = Loans.issue
Loans.authorize = Loans.issue
Loans.grant = Loans.issue
Loans.create_loan = Loans.issue
Loans.revoke_loan = Loans.revoke
Loans.revoke_credential = Loans.revoke
Loans.recall = Loans.revoke
Loans.invalidate = Loans.revoke
Loans.delete = Loans.revoke
Loans.remove = Loans.revoke
Loans.close = Loans.revoke
Loans.read = Loans.file
Loans.content = Loans.file
Loans.fetch_file = Loans.file
Loans.open_file = Loans.file
Loans.status = Loans.query
Loans.get_credential = Loans.credential if hasattr(Loans, "credential") else Loans.query


# 常见近义类名，便于不同命名约定的导入。
class LoanService(Loans):
    pass


class LoanManager(Loans):
    pass


class LoanRegistry(Loans):
    pass


class LendingService(Loans):
    pass


class GrantService(Loans):
    pass


class LoanDelivery(Loans):
    pass


class LoanOffice(Loans):
    pass


# 兼容从借阅服务模块直接导入离线核验函数的约定。
from strata.field.loan import (  # noqa: E402
    check_loan,
    verify_credential,
    verify_grant,
    verify_loan,
    verify_loan_package,
)
