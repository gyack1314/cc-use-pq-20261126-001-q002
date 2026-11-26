# Strata Vault · 地层档案库

现场记录可以在离线工作站分片制作成档案包，运抵接收站后按所缺分片续传。接收站校验完整档案，再以不可变版本发布，同一字节对象可供多个版本共享。报告引用可以固定具体版本。库房发现介质损坏时可以查出受影响的版本，输入经验证的字节完成修复。示例和测试均使用本地合成记录。

## 运行

使用 Python 3.11 或更高版本，并预装 `requirements.txt` 中的版本。将库目录置于本机可靠的文件系统上。服务默认绑定环回地址，供受信任的接收站与维护人员使用。目录应由服务独占写入。

```bash
python -m strata --data vault-data
python -m strata.field --help
python -m unittest discover -s tests -v
python -m compileall -q strata
```

服务启动后可通过 `/docs` 查看接口、请求结构和参数。所有时刻和期限均使用整数秒，时刻基于 Unix 时间。

## 入库与版本

先向 `POST /collections` 提交 `name` 与 `retention_seconds` 创建馆藏。馆藏初始头版本为 0。现场用 `python -m strata.field capture` 将正常文件目录封装成可搬运的本地档案包。捕获参数包含馆藏名、源端令牌和它所依据的头版本。原目录请保持静止直至捕获完成。可用 `check` 校验现场档案，可在接收站用 `submit` 上传。弱网导致响应丢失时，用同一个档案包重新提交会回到同一会话并查询缺片。

`POST /collections/{collection}/deposits` 接收 `token`、`parent`、`lifetime_seconds` 及 `manifest`。清单版本为 `1`，每个文件包含 `path`、`size`、`sha256` 和按原文件顺序排列的 `parts`。分片由 `sha256` 与 `size` 描述。清单按路径排序后生成 UTF-8 JSON 指纹，文件内分片顺序参与指纹。空文件可以入库。档案最多 500 个文件、8192 个分片引用、4 GiB 逻辑字节，单片最多 16 MiB。文件路径须在不同操作系统上保持唯一，保留 `_vault` 给出库元数据。

逐片以 `application/octet-stream` 上送到 `PUT /deposits/{id}/parts/{digest}`。重复上传保留已有收据，共享字节只落盘一次。将 `POST /deposits/{id}/publish` 作为最后一步。系统会核对全文件摘要，并比较当前头版本与提交时依据的版本。图层两次分别基于同一头版本送审时，只有一次可以成为下一版。发布回执丢失可再次请求同一会话。取消及到期的会话保留原令牌和清单痕迹。

## 取回与维护

每个历史版本可按馆藏、版本号和清单摘要引用。可用 `GET /collections/{collection}/revisions/{number}/file?path=…` 取回单文件，支持单个字节范围。服务先核对组成该文件的全部字节，再发送成功响应。完整 ZIP 可通过同一路径下的 `package` 取回，附 `_vault/manifest.json` 和 `_vault/receipt.json`。`python -m strata.field verify` 需要已知的馆藏、版本和清单摘要，支持在验证成功后还原到新目录。外部传来的 ZIP 应使用已可信保存的引用核对。

- `coverage` 显示各文件受已知介质问题的影响。取回未涉及损坏对象的文件仍可继续。
- `holds/{reference}` 支持固定与解除版本。头版本、仍在保留期的版本和引用未解除的版本会阻止退役，退役保留版本清单和事件。
- `/operations/scan` 分页重新读取介质。事件编号用于把修复请求绑定到仍有效的损坏记录。一次修复会恢复该对象被多个版本共享的字节。
- `/operations/forecast` 与馆藏的 `footprint` 分别显示全库待回收对象和馆藏的保护占用。先执行 `expire` 释放已到期会话的收据，再用 `mark` 和 `sweep` 回收。已标记对象会暂停接收新收据，回收进程重启后可继续。
- `/operations/reconcile` 可核对未入目录的物理文件，默认只读。`/operations/staging-cleanup` 清理中断写入的临时文件。
- `/operations/audit` 检查目录中的版本链、保留、清单和收据关系。介质字节另由扫描验证。`/events` 可查库级事件或按馆藏过滤。

大文件取回时，服务在同一次目录事务中核验并准备响应，完成后释放写锁并送出数据。准备过程会占用本机暂存空间。业务繁忙时客户端可在收到临时繁忙响应后按原令牌重试。

## 联合借阅交付

外馆借阅以不可变版本上的**显式路径范围**签发：`POST /collections/{collection}/revisions/{number}/loans`，请求体给出 `paths` 与可选的固定 `reference`（也可用 `PUT .../loans/{reference}` 幂等签发）。返回中包含一次性 bearer `token`、仅含获准路径的范围清单 `manifest`/`files` 与离线核验凭据 `credential`。同一字节在库内挂了多个路径时，未列入范围的别名路径、未公开路径及其摘要都不会进入清单、查询结果或借阅 ZIP；同一字节的多个路径分别授权后均可正常取回。再次签发更大的范围会得到不同的 `reference`/`token`，两次范围互不影响。

外馆凭凭据访问 `GET /loans/{token}`（查询范围）、`GET /loans/{token}/file?path=…`（支持字节范围）与 `GET /loans/{token}/package`（仅含获准文件的 ZIP）。凭据也可放在 `Authorization: Bearer …`、`X-Loan-Token` 或 `?credential=`。撤回用 `DELETE /collections/{c}/revisions/{n}/loans/{reference}`（或 `POST .../revoke`、`DELETE /loans/{token}`），立即拒绝该凭据的一切新查询与下载，包括此前发出的包地址。已经下载的 ZIP 仍可用签发时的范围摘要离线核对：借阅包内 `_vault/manifest.json` 是范围清单、`_vault/receipt.json` 的 `manifest_sha256` 是范围摘要，因此可直接用 `verify_package(..., expected_manifest=<scope_sha256>, ...)`，或用 `strata.field.loan.verify_loan(package, credential, destination=...)`（支持凭据 dict/JSON 文件、参数互换与还原目录核对）。资料负责人继续使用不带凭据的原版本 `file`/`package` 接口，可见全部路径。

保留回收只把**尚有效（未撤回、未过期）的借阅签发范围**视为引用：版本退役后，获准文件的组成对象仍被 `loan_parts` 保护，`mark`/`sweep` 与 `forecast` 不会回收它们；只被同版未公开路径使用的对象仍按原规则回收。签发时若所需对象已处于 `marked` 状态或已不存在，会以 409 拒绝，避免生效签发引用已开始回收的字节；撤回后对应对象立即不再受旧签发保护。`/operations/objects/{digest}/references` 与馆藏 `footprint` 会附带借阅引用情况。

