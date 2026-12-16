# 数据许可说明 / Data licence notice

这份文件只讲一件事：仓库里的**代码**和仓库里的**域名清单**不是同一个许可，
把它们打包分发的人需要知道分出去的是什么。

## 一句话结论

| 内容 | 许可 | 位置 |
| --- | --- | --- |
| 全部 Rust 代码 | Apache-2.0 | `Cargo.toml` 的 `license`，`src/` 下所有 `.rs` |
| 内置域名清单（两批全部主机名常量） | CC BY-SA 4.0，© 哥哥科技 | `src/rules/mod.rs` 的 `IQIYI_ENDPOINTS` / `TENCENT_ENDPOINTS` / `BILIBILI_ENDPOINTS` / `DOUYU_ENDPOINTS` / `DOUYU_TELEMETRY` / `UNSEEN_FROM_HERE` / `DISCOVERY_ENDPOINTS` / `NODE_VENDORS` / `PROTECTED`，以及由它们构造出的内置规则行 |

`Cargo.toml` 里的 `license = "Apache-2.0"` 说的是这个包**自己写的代码**。
它不把那份域名清单变成 Apache-2.0，也不该被这样理解。
清单按**一个整体**给出许可，不按常量拆开：再分发的人不需要判断哪一行来自哪里，
只要带走这份声明和署名就够了。

## 哪些内容属于"派生数据"

**派生**指的是这批域名的来源，不是许可的边界——上面的表已经把整份清单一次性放进 CC BY-SA 4.0。
`src/rules/mod.rs` 里的第二批端点常量（斗鱼、虎牙、快手、小红书、节点厂商、NAT 探测）
取自社区清单 **光复网路计划 / `ucxn/Ban-PCDN_Anti-P2P`**：

- 上游地址：<https://github.com/ucxn/Ban-PCDN_Anti-P2P>
- 上游许可：CC BY-SA 4.0 — <https://creativecommons.org/licenses/by-sa/4.0/deed.zh-hans>
- 上游署名：© 哥哥科技
- 取用日期：2026-12-12，取该仓库自己发布的 hosts 导出里出现的具体主机名

对上游行集做了四件事，都在代码注释里逐条写明：

1. 只出现在上游表格里作为**关键字**（`*httpdns*`、`*tracker*`、`*gslb*`）而非主机名的行——不收，
   hosts 文件表达不了后缀匹配，写成顶点域会 sinkhole 一个没人确认过的名字。
2. `pool.ntp.org`——不收，它不是 PCDN 端点。
3. 本机的解析观测拿不到答案的 7 个名字——不删，移进 `Conf::Suspect` 隔离层，
   由 `sinkhole_quarantine` 决定是否执法。
4. 新增 `PROTECTED` 反向名单。**"要有反向名单"这个做法**来自上游；
   名单里的条目是按厂商静态域名自己整理的。

按 CC BY-SA 4.0 的 ShareAlike 条款，这份**改过的域名清单**继续以 CC BY-SA 4.0 提供。
代码许可不受它影响，数据许可也不受代码影响——分层是明确的。

同一张表里还有两份来历不同的名单，它们**跟着清单走同一个许可**，不是例外：

- 第一批（爱奇艺、腾讯视频、B 站）的 `IQIYI_ENDPOINTS`、`TENCENT_ENDPOINTS`、`BILIBILI_ENDPOINTS`：
  不是抄上游那一行，是跟多个公开来源交叉核对出来的，其中包含上面那份清单。核对过不等于每条都能证明
  与上游无关，所以按 CC BY-SA 4.0 提供，署名一并写在这里——免得 downstream 只读第一批就以为整份数据是自己的。
- `PROTECTED` 反向名单：条目是本仓库按厂商静态域名自己整理的，只有"要有反向名单"这个做法来自上游。
  自己写的条目当然可以自己定，但把它单独摘出去就得要求每个再分发的人按常量拆分许可，这份文件不想这样。

## 不在清单许可范围内的部分

- 采集、打分、处置、界面、命令行等一切逻辑代码。
- `src/config.rs` 的 `CRITICAL` / `MEETING` / `MEETING_PATHS`：进程名与安装路径，来自本机安装核对和
  厂商公开的主进程名，不是上面那份主机名清单的子集，也不受它影响。
- 运行时通过订阅下载到的第三方清单：**不在本文件覆盖范围内**。那份数据的许可由清单自己声明，
  工具会把它声明的署名与来源随缓存一起保留，并在 `status` 与界面里显示出来。

## 再分发这份清单时要做的事

1. 带上这份 `LICENSE-data.md`（或等价的署名+许可声明），代码包和数据声明都要能看见。
2. 保留署名：`© 哥哥科技`、上游链接、CC BY-SA 4.0 链接、以及"这是修改过的版本"这一事实
   （上面四条改动就是修改说明）。
3. 如果你又往里加了域名，加进去的部分在 ShareAlike 下同样以 CC BY-SA 4.0 提供。
   只改代码、不动清单，不需要改动这一层。
4. 别把清单单独抽出来当"Apache-2.0 数据集"发布——那是这份文件存在的唯一理由。

## 中英对照摘要 (for downstream redistributors)

Every hostname constant in `src/rules/mod.rs` — the first-batch vendor endpoints
(`IQIYI_ENDPOINTS`, `TENCENT_ENDPOINTS`, `BILIBILI_ENDPOINTS`), the second batch taken from
`ucxn/Ban-PCDN_Anti-P2P` (© 哥哥科技), and the `PROTECTED` reverse list — is one data layer
offered under **CC BY-SA 4.0**, while the code in this repository is **Apache-2.0**. The
licence is not split per constant: cross-checking the first batch against several public
sources does not prove that no name in it is upstream's, so it carries the same terms.
Keep this notice, the attribution, the upstream link and the list of modifications when
redistributing the data, and publish any extension of the list under CC BY-SA 4.0 as well.
Rule files fetched at runtime carry their own attribution, which this tool preserves
alongside the cache.
