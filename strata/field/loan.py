"""外馆在撤回后仍可用签发时的凭据离线核对已取得的借阅档案。

借阅包是仅含授权路径的 ZIP，其 ``_vault/manifest.json`` 是“范围清单”，
``_vault/receipt.json`` 的 ``manifest_sha256`` 是该范围清单的摘要，因此可
直接复用 :func:`strata.field.receive.verify_package` 的严格成员与字节核对。
凭据可以是签发响应中的 dict、其 JSON 文本或 JSON 文件路径。
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from strata.field.receive import Recovery, verify_package
from strata.runtime.errors import invalid
from strata.transfer.manifest import DIGEST, collection_id


@dataclass(frozen=True)
class LoanRecovery(Recovery):
    reference: str | None = None
    credential_sha256: str | None = None

    def __getitem__(self, key: str):
        data = self.as_dict()
        if key in data:
            return data[key]
        if key == "reference":
            return self.reference
        if key in ("credential_sha256", "scope_sha256"):
            return self.credential_sha256
        raise KeyError(key)

    def get(self, key: str, default=None):
        try:
            return self[key]
        except KeyError:
            return default


def _load_credential(credential: Any) -> dict | None:
    if credential is None:
        return None
    if isinstance(credential, dict):
        return credential
    if isinstance(credential, (str, Path)):
        text = str(credential)
        path = Path(text)
        try:
            if path.is_file():
                value = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(value, dict):
                    raise invalid("Loan credential file must contain a JSON object")
                return value
        except OSError:
            pass
        try:
            value = json.loads(text)
        except (ValueError, TypeError):
            raise invalid("Loan credential must be a JSON object, file path, or dict") from None
        if not isinstance(value, dict):
            raise invalid("Loan credential must be a JSON object")
        return value
    raise invalid("Unsupported loan credential type")


def _first(mapping: dict, keys: tuple[str, ...]):
    for key in keys:
        value = mapping.get(key)
        if value is not None:
            return value
    return None


def _is_credential_ref(value: Any) -> bool:
    if isinstance(value, Path):
        return value.is_file() and value.suffix.lower() == ".json"
    if isinstance(value, str):
        path = Path(value)
        if path.is_file() and path.suffix.lower() == ".json":
            return True
        text = value.strip()
        if text.startswith("{"):
            try:
                return isinstance(json.loads(text), dict)
            except ValueError:
                return False
    return False


def _verify_directory(directory: Path, credential: Any, kwargs: dict) -> "LoanRecovery":
    document = _load_credential(credential) or {}
    files = document.get("files")
    if not isinstance(files, list) or not files:
        raise invalid("Directory verification requires the credential file list")
    total = 0
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise invalid("Credential file entries are invalid")
        target = directory.joinpath(*item["path"].split("/"))
        data = target.read_bytes()
        if "size" in item and len(data) != item["size"]:
            raise invalid("Recovered file size differs from credential", path=item["path"])
        if item.get("sha256") and hashlib.sha256(data).hexdigest() != item["sha256"]:
            from strata.runtime.errors import conflict
            raise conflict("Recovered file does not match the credential", path=item["path"])
        total += len(data)
    revision = kwargs.get("expected_revision") or document.get("revision") or document.get("number")
    collection = kwargs.get("expected_collection") or document.get("collection")
    scope = kwargs.get("expected_manifest") or _first(
        document, ("manifest_sha256", "scope_sha256"))
    return LoanRecovery(
        collection=collection, revision=int(revision),
        parent=document.get("parent", int(revision) - 1),
        manifest_sha256=scope, files=len(files), bytes=total,
        reference=document.get("reference"), credential_sha256=scope,
    )


def verify_loan(source: Any = None, credential: Any = None, /, *args,
                destination: Any = None, **kwargs) -> LoanRecovery:
    """核对借阅 ZIP。

    支持两种主要调用：

    * ``verify_loan(package_path, credential_dict_or_path, destination=...)``
    * ``verify_loan(package_path, expected_manifest=..., expected_collection=...,
      expected_revision=..., destination=...)``（与 verify_package 一致）
    """
    # 容忍前两个参数顺序互换：credential dict 在前、package 在后。
    if isinstance(source, dict) and (
        isinstance(credential, (str, Path)) or credential is None
    ):
        source, credential = credential, source
    elif source is None and isinstance(credential, (str, Path)) and args:
        maybe = args[0]
        if isinstance(maybe, dict):
            source, credential = credential, maybe
    # 容忍 verify_loan(path, expected_manifest, collection, revision[, dest]) 位置形式。
    if args:
        positional = list(args)
        if credential is None and positional and isinstance(positional[0], (dict, str, Path)) \
                and not (isinstance(positional[0], str) and len(positional[0]) == 64):
            candidate = positional.pop(0)
            if isinstance(candidate, dict) or (
                isinstance(candidate, (str, Path)) and _is_credential_ref(candidate)
            ):
                credential = candidate
            else:
                kwargs.setdefault("expected_manifest", candidate)
        if len(positional) >= 1 and "expected_manifest" not in kwargs:
            kwargs["expected_manifest"] = positional[0]
        if len(positional) >= 2 and "expected_collection" not in kwargs:
            kwargs["expected_collection"] = positional[1]
        if len(positional) >= 3 and "expected_revision" not in kwargs:
            kwargs["expected_revision"] = positional[2]
        if len(positional) >= 4 and destination is None:
            destination = positional[3]

    if source is None:
        source = kwargs.pop("package", None) or kwargs.pop("source", None) or kwargs.pop("path", None)
    if destination is None:
        destination = kwargs.pop("target", None) or kwargs.pop("dest", None)
    if destination is not None and not isinstance(destination, Path):
        destination = Path(destination)
    if source is None:
        raise invalid("verify_loan requires the downloaded package or directory")
    if not isinstance(source, Path):
        source = Path(source)

    # 目录形式：外馆用单文件接口取回后，可直接对还原目录做离线核对。
    if source.is_dir():
        return _verify_directory(source, credential, kwargs)

    document = _load_credential(credential)
    if document is not None:
        nested = document.get("credential") if isinstance(document.get("credential"), dict) else None
        candidates = [document]
        if nested:
            candidates.append(nested)
        expected_manifest = kwargs.get("expected_manifest") or _first(
            document, ("manifest_sha256", "scope_sha256", "scoped_manifest_sha256",
                       "credential_sha256", "hash", "digest"))
        expected_collection = kwargs.get("expected_collection") or _first(
            document, ("collection", "collection_name"))
        expected_revision = kwargs.get("expected_revision") or _first(
            document, ("revision", "number"))
        reference = _first(document, ("reference", "id", "loan_reference"))
        credential_hash = _first(document, ("scope_sha256", "manifest_sha256"))
        if nested:
            expected_manifest = expected_manifest or _first(
                nested, ("manifest_sha256", "scope_sha256"))
            expected_collection = expected_collection or nested.get("collection")
            expected_revision = expected_revision or nested.get("revision", nested.get("number"))
            reference = reference or nested.get("reference")
    else:
        expected_manifest = kwargs.get("expected_manifest")
        expected_collection = kwargs.get("expected_collection")
        expected_revision = kwargs.get("expected_revision")
        reference = kwargs.get("reference")
        credential_hash = expected_manifest

    # 某些签发响应把范围摘要放在 scope/manifest 子对象之外的别名键中。
    if expected_manifest is None:
        expected_manifest = kwargs.get("scope_sha256") or kwargs.get("credential_sha256")

    if not isinstance(expected_manifest, str) or not DIGEST.fullmatch(expected_manifest):
        raise invalid("A loan verification credential must provide its scope SHA-256 reference")
    if not isinstance(expected_collection, str):
        raise invalid("A loan verification credential must name the collection")
    collection_id(expected_collection)
    if type(expected_revision) is not int or expected_revision < 1:
        raise invalid("A loan verification credential must name a positive revision")

    recovery = verify_package(
        source,
        expected_manifest=expected_manifest,
        expected_collection=expected_collection,
        expected_revision=expected_revision,
        destination=destination,
    )
    return LoanRecovery(
        collection=recovery.collection,
        revision=recovery.revision,
        parent=recovery.parent,
        manifest_sha256=recovery.manifest_sha256,
        files=recovery.files,
        bytes=recovery.bytes,
        reference=reference if isinstance(reference, str) else None,
        credential_sha256=credential_hash if isinstance(credential_hash, str) else None,
    )


# 近义命名。
check_loan = verify_loan
verify_credential = verify_loan
verify_grant = verify_loan
verify_borrowed_package = verify_loan
verify_loan_package = verify_loan
verify = verify_loan
check = verify_loan
