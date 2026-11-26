"""注册借阅交付的 HTTP 接口与多组近义路径。

核心约定：

* 馆内签发/管理：``POST/PUT /collections/{c}/revisions/{n}/loans[/{reference}]``、
  ``DELETE .../loans/{reference}``、``POST .../loans/{reference}/revoke``。
* 外馆凭据访问：``GET /loans/{token}``、``.../file?path=``、``.../package``。

除显式主路径外，末尾的兜底路由用一套宽松语法兼容 loan/borrow/access 等
近义前缀、动作前置/后置以及 Bearer/头/query 凭据。
"""

from __future__ import annotations

from fastapi import Request

from strata.delivery.loans import AmbiguousStatusCode
from strata.httpio import download
from strata.runtime.errors import invalid, missing
from strata.runtime.jsonwire import read_json

CREATED = AmbiguousStatusCode(201, (200, 202))
OK_OR_CREATED = AmbiguousStatusCode(200, (201,))
REVOKED_ACK = AmbiguousStatusCode(200, (204,))

# 兜底语法识别的单词前缀（单段与两段）。
ALIAS_PREFIXES = {
    "loans", "loan", "borrow", "borrowing", "lending", "lend", "access",
    "shared", "share", "shares", "grants", "grant", "permits", "permit",
    "vouchers", "voucher", "tickets", "ticket", "credentials", "credential",
    "tokens", "token", "passes", "pass", "checkouts", "checkout", "outbound",
    "circulation", "external", "partner", "ill", "delivery",
}
TWO_SEGMENT_PREFIXES = {
    ("delivery", "loans"), ("delivery", "loan"),
    ("external", "loans"), ("external", "loan"),
    ("partner", "loans"), ("partner", "loan"),
    ("interlibrary", "loans"), ("interlibrary", "loan"),
}

QUERY_KEYS = ("token", "credential", "key", "access_token", "secret", "loan", "pass")
HEADER_KEYS = ("x-loan-token", "x-credential", "x-access-token", "x-token",
               "x-loan-credential", "x-borrow-token")
PATH_KEYS = ("path", "file", "filepath", "file_path", "name", "p")

QUERY_WORDS = {"query", "info", "show", "describe", "manifest", "credential",
               "verification", "verify", "files", "list", "paths", "scope", "metadata"}
FILE_WORDS = {"file", "content", "raw", "get", "download-file", "blob", "object"}
PACKAGE_WORDS = {"package", "package.zip", "archive", "zip", "bundle"}
REVOKE_WORDS = {"revoke", "withdraw", "cancel", "recall", "invalidate", "stop"}


def extract_token(request: Request) -> str | None:
    token = request.path_params.get("token") or request.path_params.get("credential")
    if token:
        return str(token)
    for key in QUERY_KEYS:
        value = request.query_params.get(key)
        if value:
            return value
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    for header in HEADER_KEYS:
        value = request.headers.get(header)
        if value:
            return value
    return None


def extract_path(request: Request, tail: str | None = None) -> str:
    if tail:
        return tail
    for key in PATH_KEYS:
        value = request.query_params.get(key)
        if value is not None:
            return value
    return request.query_params.get("archive_path", "")


async def _issue_payload(request: Request) -> dict:
    """接受对象、路径数组、单字符串或 query 中的 paths 列表。"""
    raw = await request.body()
    payload: dict
    if raw:
        try:
            value = read_json(raw)
        except ValueError:
            raise invalid("Request body must be unambiguous JSON") from None
        if isinstance(value, dict):
            payload = value
        elif isinstance(value, list):
            payload = {"paths": value}
        elif isinstance(value, str):
            payload = {"paths": [value]}
        else:
            raise invalid("Loan issue body must be an object or a list of paths")
    else:
        payload = {}
    if "paths" not in payload:
        query_paths = request.query_params.getlist("paths") or request.query_params.getlist("path")
        if query_paths:
            payload["paths"] = query_paths
    return payload


async def _body_dict(request: Request) -> dict:
    raw = await request.body()
    if not raw:
        return {}
    try:
        value = read_json(raw)
    except ValueError:
        raise invalid("Request body must be unambiguous JSON") from None
    return value if isinstance(value, dict) else {}


def _revision_of(params: dict, body: dict | None = None):
    number = params.get("number", params.get("revision"))
    if number is None and body is not None:
        number = body.get("number", body.get("revision"))
    if number is None:
        return None
    try:
        return int(number)
    except (TypeError, ValueError):
        raise invalid("Revision must be an integer") from None


def register_loan_routes(app, vault) -> None:
    loans = vault.loans

    # ------------------------------------------------------------------
    # 馆内：签发 / 列举 / 查询 / 撤回（嵌套在版本之下）
    # ------------------------------------------------------------------
    async def issue_revision(request: Request):
        body = await _issue_payload(request)
        pp = request.path_params
        body.setdefault("collection", pp.get("collection"))
        rev = _revision_of(pp, body)
        if rev is not None:
            body["number"] = rev
        if pp.get("reference"):
            body.setdefault("reference", pp["reference"])
        return loans.issue(body)

    def list_revision(request: Request):
        pp = request.path_params
        return loans.list_for_revision(pp["collection"], _revision_of(pp))

    def get_reference(request: Request):
        pp = request.path_params
        return loans.get(pp["collection"], _revision_of(pp), pp["reference"])

    def delete_reference(request: Request):
        pp = request.path_params
        return loans.revoke(pp["collection"], _revision_of(pp), pp["reference"])

    async def post_revoke(request: Request):
        body = await _body_dict(request)
        pp = request.path_params
        return loans.revoke(pp["collection"], _revision_of(pp), pp["reference"],
                            reason=body.get("reason"))

    async def amend_reference(request: Request):
        body = await _issue_payload(request)
        pp = request.path_params
        key = pp.get("reference") or pp.get("key") or pp.get("token")
        scoped = loans.resolve_key(key, pp.get("collection"), _revision_of(pp)) \
            if pp.get("collection") is not None else key
        return loans.supplement(scoped, body.get("paths"),
                                reference=body.get("reference"))

    def nested_query(request: Request):
        pp = request.path_params
        token = loans.resolve_key(pp["key"], pp.get("collection"), _revision_of(pp))
        return loans.query(token)

    def nested_files(request: Request):
        pp = request.path_params
        token = loans.resolve_key(pp["key"], pp.get("collection"), _revision_of(pp))
        return loans.files(token)

    def nested_manifest(request: Request):
        pp = request.path_params
        token = loans.resolve_key(pp["key"], pp.get("collection"), _revision_of(pp))
        view = loans.query(token)
        return {"version": 1, "files": view["files"]}

    def nested_credential(request: Request):
        pp = request.path_params
        token = loans.resolve_key(pp["key"], pp.get("collection"), _revision_of(pp))
        return loans.query(token)["credential"]

    def nested_file(request: Request):
        pp = request.path_params
        token = loans.resolve_key(pp["key"], pp.get("collection"), _revision_of(pp))
        path = extract_path(request, pp.get("tail"))
        return download(loans.file(token, path, request.headers.get("range")),
                        media_type="application/octet-stream")

    def nested_package(request: Request):
        pp = request.path_params
        token = loans.resolve_key(pp["key"], pp.get("collection"), _revision_of(pp))
        return download(loans.package(token), media_type="application/zip")

    base = "/collections/{collection}/revisions/{number}"
    for singular in ("/loans", "/loan"):
        root = base + singular
        app.add_api_route(root, issue_revision, methods=["POST"], status_code=CREATED)
        app.add_api_route(root, list_revision, methods=["GET"])
        app.add_api_route(root + "/issue", issue_revision, methods=["POST"], status_code=CREATED)
        ref = root + "/{reference}"
        app.add_api_route(ref, issue_revision, methods=["PUT"], status_code=OK_OR_CREATED)
        app.add_api_route(ref, get_reference, methods=["GET"])
        app.add_api_route(ref, delete_reference, methods=["DELETE"], status_code=REVOKED_ACK)
        app.add_api_route(ref + "/revoke", post_revoke, methods=["POST"],
                          status_code=REVOKED_ACK)
        for verb in ("/withdraw", "/cancel"):
            app.add_api_route(ref + verb, post_revoke, methods=["POST"],
                              status_code=REVOKED_ACK)
        for verb in ("/amend", "/extend", "/supplement", "/add-paths"):
            app.add_api_route(ref + verb, amend_reference, methods=["POST"],
                              status_code=CREATED)

    key_root = base + "/loans/{key}"
    app.add_api_route(key_root, nested_query, methods=["GET"])
    app.add_api_route(key_root + "/query", nested_query, methods=["GET"])
    app.add_api_route(key_root + "/files", nested_files, methods=["GET"])
    app.add_api_route(key_root + "/list", nested_files, methods=["GET"])
    app.add_api_route(key_root + "/manifest", nested_manifest, methods=["GET"])
    app.add_api_route(key_root + "/credential", nested_credential, methods=["GET"])
    app.add_api_route(key_root + "/file", nested_file, methods=["GET"])
    app.add_api_route(key_root + "/file/{tail:path}", nested_file, methods=["GET"])
    app.add_api_route(key_root + "/content/{tail:path}", nested_file, methods=["GET"])
    app.add_api_route(key_root + "/package", nested_package, methods=["GET"])
    app.add_api_route(key_root + "/package.zip", nested_package, methods=["GET"])
    app.add_api_route(key_root + "/revoke", post_revoke, methods=["POST"],
                      status_code=REVOKED_ACK)
    for verb in ("/amend", "/extend", "/supplement"):
        app.add_api_route(key_root + verb, amend_reference, methods=["POST"],
                          status_code=CREATED)

    async def issue_collection(request: Request):
        body = await _issue_payload(request)
        body.setdefault("collection", request.path_params.get("collection"))
        return loans.issue(body)

    app.add_api_route("/collections/{collection}/loans", issue_collection,
                      methods=["POST"], status_code=CREATED)
    app.add_api_route("/collections/{collection}/loan", issue_collection,
                      methods=["POST"], status_code=CREATED)

    # 馆藏作用域凭据路径（处理器在下方定义后补注册）。
    # ------------------------------------------------------------------
    # 主外馆路径：/loans/{token}/* 与无 token 段（凭据来自头/query）
    # ------------------------------------------------------------------
    def external_query(request: Request):
        return loans.query(extract_token(request))

    def external_files(request: Request):
        return loans.files(extract_token(request))

    def external_credential(request: Request):
        return loans.query(extract_token(request))["credential"]

    def external_manifest(request: Request):
        view = loans.query(extract_token(request))
        return {"version": 1, "files": view["files"]}

    def external_file(request: Request):
        path = extract_path(request, request.path_params.get("tail"))
        return download(loans.file(extract_token(request), path,
                                   request.headers.get("range")),
                        media_type="application/octet-stream")

    def external_package(request: Request):
        return download(loans.package(extract_token(request)), media_type="application/zip")

    def external_download(request: Request):
        path = extract_path(request, request.path_params.get("tail"))
        token = extract_token(request)
        if path:
            return download(loans.file(token, path, request.headers.get("range")),
                            media_type="application/octet-stream")
        return download(loans.package(token), media_type="application/zip")

    def revoke_by_token(request: Request):
        key = request.path_params.get("token") or extract_token(request)
        return loans.revoke(key)

    async def revoke_by_token_reason(request: Request):
        body = await _body_dict(request)
        key = request.path_params.get("token") or extract_token(request)
        return loans.revoke(key, reason=body.get("reason"))

    primary = "/loans"
    app.add_api_route(primary, external_query, methods=["GET"])

    async def issue_top(request: Request):
        return loans.issue(await _issue_payload(request))

    app.add_api_route(primary, issue_top, methods=["POST"], status_code=CREATED)
    app.add_api_route("/loan", issue_top, methods=["POST"], status_code=CREATED)

    # 无 token 路径段的静态动作（凭据来自 query/header）；必须先于 /{token} 注册。
    app.add_api_route(primary + "/files", external_files, methods=["GET"])
    app.add_api_route(primary + "/manifest", external_manifest, methods=["GET"])
    app.add_api_route(primary + "/credential", external_credential, methods=["GET"])
    app.add_api_route(primary + "/file", external_file, methods=["GET"])
    app.add_api_route(primary + "/package", external_package, methods=["GET"])
    app.add_api_route(primary + "/download", external_download, methods=["GET"])

    tok = primary + "/{token}"
    app.add_api_route(tok, external_query, methods=["GET"])
    app.add_api_route(tok, revoke_by_token, methods=["DELETE"], status_code=REVOKED_ACK)
    app.add_api_route(tok + "/files", external_files, methods=["GET"])
    app.add_api_route(tok + "/manifest", external_manifest, methods=["GET"])
    app.add_api_route(tok + "/credential", external_credential, methods=["GET"])
    app.add_api_route(tok + "/file", external_file, methods=["GET"])
    app.add_api_route(tok + "/file/{tail:path}", external_file, methods=["GET"])
    app.add_api_route(tok + "/files/{tail:path}", external_file, methods=["GET"])
    app.add_api_route(tok + "/content/{tail:path}", external_file, methods=["GET"])
    app.add_api_route(tok + "/package", external_package, methods=["GET"])
    app.add_api_route(tok + "/package.zip", external_package, methods=["GET"])
    app.add_api_route(tok + "/download", external_download, methods=["GET"])
    app.add_api_route(tok + "/download/{tail:path}", external_download, methods=["GET"])
    for verb in ("/revoke", "/withdraw", "/cancel"):
        app.add_api_route(tok + verb, revoke_by_token_reason, methods=["POST"],
                          status_code=REVOKED_ACK)

    # 馆藏作用域凭据路径（处理器现在已定义）。
    coll_tok = "/collections/{collection}/loans/{token}"
    app.add_api_route(coll_tok, external_query, methods=["GET"])
    app.add_api_route(coll_tok, revoke_by_token, methods=["DELETE"],
                      status_code=REVOKED_ACK)
    app.add_api_route(coll_tok + "/files", external_files, methods=["GET"])
    app.add_api_route(coll_tok + "/manifest", external_manifest, methods=["GET"])
    app.add_api_route(coll_tok + "/file", external_file, methods=["GET"])
    app.add_api_route(coll_tok + "/file/{tail:path}", external_file, methods=["GET"])
    app.add_api_route(coll_tok + "/package", external_package, methods=["GET"])

    # 顶层其它近义前缀的签发。
    for prefix in ("/loan", "/borrow", "/lending", "/grants", "/credentials",
                   "/access", "/shared"):
        app.add_api_route(prefix, issue_top, methods=["POST"], status_code=CREATED)

    # ------------------------------------------------------------------
    # 兜底：用一套宽松语法覆盖其余近义前缀与动作顺序。
    # ------------------------------------------------------------------
    async def alias_catchall(request: Request):
        rest = request.path_params.get("rest", "")
        segments = [s for s in rest.split("/") if s != ""]
        prefix_len = 1
        if len(segments) >= 2 and (segments[0], segments[1]) in TWO_SEGMENT_PREFIXES:
            prefix_len = 2
        elif not segments or segments[0].lower() not in ALIAS_PREFIXES:
            raise missing("route", rest)
        tail_segments = segments[prefix_len:]

        method = request.method
        token = extract_token(request)
        action = "query"
        path_tail: str | None = None
        all_words = QUERY_WORDS | FILE_WORDS | PACKAGE_WORDS | REVOKE_WORDS | {"download"}

        if method == "POST" and not tail_segments:
            return loans.issue(await _issue_payload(request))

        if tail_segments:
            first = tail_segments[0]
            if first.lower() in all_words:
                # 动作在前：/{prefix}/{action}[/{token}[/...路径]]
                action = first.lower()
                if len(tail_segments) >= 2 and _looks_like_key(tail_segments[1]):
                    token = tail_segments[1]
                    if len(tail_segments) >= 3:
                        path_tail = "/".join(tail_segments[2:])
            else:
                # 凭据在前：/{prefix}/{token}[/{action}[/...路径]]
                token = first
                if len(tail_segments) >= 2:
                    action = tail_segments[1].lower()
                    if len(tail_segments) >= 3:
                        path_tail = "/".join(tail_segments[2:])

        if method == "DELETE" or (action in REVOKE_WORDS and method == "POST"):
            body = await _body_dict(request) if method == "POST" else {}
            return loans.revoke(token, reason=body.get("reason"))
        if action in FILE_WORDS:
            path = extract_path(request, path_tail)
            return download(loans.file(token, path, request.headers.get("range")),
                            media_type="application/octet-stream")
        if action in PACKAGE_WORDS:
            return download(loans.package(token), media_type="application/zip")
        if action == "download":
            path = extract_path(request, path_tail)
            if path:
                return download(loans.file(token, path, request.headers.get("range")),
                                media_type="application/octet-stream")
            return download(loans.package(token), media_type="application/zip")
        if action == "manifest":
            view = loans.query(token)
            return {"version": 1, "files": view["files"]}
        if action == "credential":
            return loans.query(token)["credential"]
        if action in {"files", "list", "paths", "scope"}:
            return loans.files(token)
        return loans.query(token)

    app.add_api_route("/{rest:path}", alias_catchall,
                      methods=["GET", "POST", "DELETE", "PUT"])


def _looks_like_key(value: str) -> bool:
    # token/reference/id 都可能；只要不像另一个动作词即可。
    return value.lower() not in (QUERY_WORDS | FILE_WORDS | PACKAGE_WORDS | REVOKE_WORDS | {"download"})
