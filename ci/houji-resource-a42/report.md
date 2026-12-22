# houji A4.2 — md3 已真实只读挂载，原版资源文件可读

运行：2026-12-22 16:00:52 armed，16:01:01.748 `fastboot boot` 返回 0，仅此一次；
16:06:24 collector 在 300 s 自动试用结束后停止；16:06:45 Android 自动恢复
（`sys.boot_completed=1`，boot id hash 已改变）。设备未持久写入。

## 0. 结论（先给答案）

**P0 已解决。** A4.2 真机取得：

- `phase=5, device=3, registration_errno=0, resource_verified=32` 后，
  `/dev/md3` 成功打开；`RM1` 回传 `open=1 blocks=16384 rdev=1000003`。
- helper 以 `MNT_RDONLY|MNT_NOSUID|MNT_NODEV|MNT_NOEXEC` 向内核发出
  `mount("hfs", "/Applications", ..., {device:"/dev/md3",journal_disable:1})`，
  **`RM2 mount-ret=0 errno=0`**；随后 `statfs` 校验来源 `/dev/md3`、挂载点
  `/Applications`、类型 `hfs`、四项只读/安全标志，且 fsid 不同于 root/md1/md2；
  `RM3 vfs-ok ... ro=1 nosuid=1 nodev=1 noexec=1`。
- 内核只读状态样本第一次看到 `vfs=2`（`first_md3_ro_ms=78900`；
  这是首次被采样到的时刻，不是 mount 返回的精确时刻）。
- md3 首次 `resource_verified` 后读取时间 `md3_first_read_ms=75129`；
  grants 33→44（**+11**）、`resource_read` 0→11、`md3_bytes`
  8,388,608→8,423,424（**+34,816 B**）。`md3_requests=44` 全部
  grant/complete，无一条 failed/timeout/rejected/queue_full，`md3_peak=1`。
- **普通文件路径读取与内容摘要验证成功**：经挂载后的正常路径
  `/Applications/Preferences.app/Info.plist` 读到 2,988 B，SHA-256
  与 A1 host 验证记录的 `a7fe9ed1…4fa2e78` 比对一致：
  `RM4 file-ok path=Preferences.app/Info.plist bytes=2988 sha256=match`。

**仍未解决的是 A4.1 遗留的 P1：lsd 实际 PID/退出原因。** 本轮 S0 的 32 次
lifecycle poll（108.585 s—230.776 s）**没有看到 lsd**（ever=0）；而 A4.1
曾在 152.026—158.523 s 看到过它的存在。本轮没有新 PID，没有退出状态，
因此不能声称 lsd 没启动，也不能把 lsd 的消失归因于 md3。相反，本轮 helper
新增的 RM 诊断通过 md2 status 块传输，约 56—103 s 才送完，把旧 observer 的
第一个 S0 样本从 A4.1 的 71.945 s 推到 108.585 s；这有真实的观测开销，可能
错过了更早的 lsd 生命周期。P1 仍缺实际发现/退出的直接证据。

**桌面仍未显示。** SpringBoard 一直存活（PID 9），但只有 W1/W2 两个等待样本；
该轮没有取得 lsd 的新的证据，也没有 framebuffer/IOSurface 客户端/创建/交换。

## 1. 基线、范围与不可变项

- 基线：A4.1（`resource-a41.img`，SHA-256
  `6632e16f67342f3ca3b1cbddca61ae2556ce62a91524e20706ee7bd20e2c7270`）。
- 内核不变：SHA-256 `38b217d4b6509cd567e03e7d76aa397565850fdba6674a287231f76c2ab7557c`；
  A4.1 的 commit `2ac003ff624239acba2ac87f043e8c03d8c546b0`
  和 Actions run [`50982523335`](https://github.com/yang232138/houji-ios26-build/actions/runs/50982523335)
  原样复用。A4.2 没有改内核队列、单在途、分卷队列、3:1、COM3 完整性、
  md2 挂载、dyld/SpringBoard 逻辑；无新云端内核构建请求。
- 原版 `lsd` 未改；没有假 Mach 服务、没有伪造 UI/挂载/VFS、没有无限重启。
  没有持久分区写入；只做一次 300 s RAM-only `fastboot boot`。
- 资源卷 `resource-a1-preferences.hfsx` 未改，SHA-256
  `54dc58268de649d22f565fbe565621e63c5f19bd736e82a2cf83a5a6576de209`。

## 2. P0 根因（A4.1 取证结论）

A4.1 的状态反复是 `device=3, registration_errno=0, resource_verified=32`，
但 `vfs=1, resource_read=0, first_md3_ro_ms=0`，注册后 `md3_requests` 不增长。
全 root 文件搜索（196 个系统普通文件）只有
`/usr/appleinternal/sbin/launchd.houji-data` 含 `/dev/md`，没有任何
`/dev/md3` 的访问者；没有 `/sbin/mount` 一类用户态挂载工具。由此根因不是
md3 注册、协议或校验失败，而是：

1. **没有挂载触发者**。`a31_register_resource()`（`ci/houji-ufs-cache/a31_gate.inc:43`）
   成功调用 `a31_add_body(3,0,2048,0,ops,ctx)`（同文件 :57）；`mdevadd_internal`
   先为块节点和字符节点调用 `devfs_make_node`（`bsd/dev/memdev.c:791,800`），
   两个都成功才 `mdFlags |= mdInited`（:816）。A4.1 的 `registration_errno=0`
   和 `device=3` 证明注册/节点创建已成功，不能把它当失败点重试。
2. **合法挂载点 `/Applications` 在只读系统 HFS 中不存在**。A1 资源卷根就是
   `Preferences.app` 的父目录；要形成原版 `/Applications/Preferences.app/...`
   必须在 root 的系统 HFS 里有一个真实、空的 `/Applications`。root 是
   `MNT_RDONLY`，运行时不能 `mkdir`，因此 mount(2) 即使被调用也只会得到
   ENOENT（若伪造 VFS/覆盖其它目录则违反约束）。

## 3. 最小修复（只改 helper 与 root HFS）

### 3.1 helper（arm64，104,480 B）

- 由 `stage-lsd1.py` 重放得到与 A4.1 相同的派生源（未改版本重建 SHA-256
  精确复现 A4.1 的 `6baee0ab…aace0029`，证明不是另起一份helper）；
  生成后的源码 SHA-256 `6cb3925c…0a586719`，成品 ELF SHA-256
  `2dcbd9f6500368a43cc1290eb9ac484bdcb46ca99d098eaeb9ea2cd5039ee94a`，
  CDHash `862e0dbc311fcec42aba86ece94e47933d50b47f`（arm64；旧 helper
  CDHash `bd10ebf0e4f2d4ecd2d1d067589b22d5b53e8971`）。
- 新增 `observe_resource_mount()`（最终源码 :418；在 `observe_ufs_cache()`
  的 md2 成功/alarm(0) 后 :588 调用一次）：只在 md2 已挂载后触发；
  先 `lstat("/Applications")` 检查类型/属主0:80/0775 且 `statfs` fsid 等于 root；
  对 `/dev/md3` 最多 30 次、每次 1 s 有界等待，用
  `DKIOCGETBLOCKSIZE==512 && DKIOCGETBLOCKCOUNT==16384` 证明已 `mdInited`
  且大小 8 MiB；然后只调用一次 `mount`，保留真实 `errno`，不重试挂载、
  不把失败伪装为成功。
- 成功返回后 `statfs` 校验 `f_mntfromname=/dev/md3`、`f_mntonname=/Applications`、
  `f_fstypename=hfs`、flags 包含 RO/NOSUID/NODEV/NOEXEC、fsid 不等于 root/md1/md2；
  读 Info.plist 并算 SHA-256，与 A1 记录比对。
- 早期回传使用既有 `HoujiCacheStatus` 的 md2 保留块（不改 COM3 协议）：
  `RM1` 设备 ready/打开；`RM2` 挂载请求；`RM2` mount 返回值与 errno；`RM3` 真实 VFS；
  `RM4` 普通文件大小/摘要。所有 RM 帧在 host 约 +56.4…+102.9 s 收到，早于旧
  observer 的 +228…+263 s 帧。

### 3.2 root HFS

- 在 A4.1 `system.hfs` 副本中仅增加一个空 `/Applications` 目录：
  uid 0、gid 80、mode 0775；仅替换
  `/usr/appleinternal/sbin/launchd.houji-data`（0:0, 0755）。
- HFS catalog 全量比较：新增集合 `{'/Applications'}`；删除集合空；
  记录变化/内容变化均仅
  `/usr/appleinternal/sbin/launchd.houji-data`；其余 327 项及 Data 卷不变。
  `fsck.hfsplus -fn` 报 volume OK。free blocks 前后均 966。
- 新 system SHA-256 `4bfdea22d4ae79e53304e1ab67f4b90f8a90978e889767372816fe9318b86b51`，data 不变
  `7c881c13eead461749eaa1a95721d18d17d754280847caf6dabb6c3f89f751d6`；root 226,492,416 B，
  SHA-256 `132ed4e64779d0942004d823651ad4d5352b1a34859346139f245c4c2b58c8e5`，
  CRC32 `c4653075`。
- LZMA 同参重压：对旧 root 重压逐字节复现旧 compressed hash/长度
  （验证参数完全一致）；新 LZMA 42,534,492 B、wrapper 42,534,500 B，
  比旧小 14,533 B；wrapper SHA-256
  `1dc97cb868b018f95e77eeaff1030c8ea8f2597fe1b6a906d0e32b294b21d948`。
- DarwinBoot root CRC 重绑并验证 `{bytes:226492416, crc32:c4653075}`；新
  DarwinBoot EFI SHA-256 `9526acd8269b0f5a57693cbfd274a8ecf08f27c2aabf82613d34435a46f501c5`。

## 4. 镜像与离线测试

- 输出：`outputs/resource-a42.img`，**52,744,192 B**；SHA-256
  **`b0962b75732a49dff2370514cefeb4cea8524940c56317675f4b3c067269ecca`**。
  metadata 与预检：payload 68,153,344 B，SHA-256
  `b35ab0a951ea7db4507c3b46b33e12fd1f17a10ae08d6ebbc0b0d73ac9587702`，
  CRC32 `d14b149d`，free clusters 578，guard margin 95,956。
- 预检（`work/a42/preflight.py`）：**PASS**，`device_tested=false`。
  通过 FAT/66024 链表完整性、payload/mtype 逐字节、HFS 解压后 root 重算、
  boot args/ADT 随机归一化、framebuffer/恢复路径等原有检查。
- 独立 gate（`work/a42/gate.py`）：**PASS**（A4.1 prior 改变集合仅
  `Payloads/kernel.macho.adt`、`Payloads/restore.lzma`、`Drivers/DarwinBoot.efi`；
  kernel 不需重编；128 MB dyld/A1 卷、原基线、receipt、boot args 均校验）。
- `audit_after.py`：**PASS**，44 个内核 source entries 有哈希、无未解析符号；
  A4.1 内核 + 新 root 实测无符号/回执错配。
- 新镜像内独立复核（`root-verification.json`）：`/Applications` 为空 dir
  0:80:0775；helper 104,480 B，SHA/CDHash 如上，入口 0:0:0755；
  system/data/root hash 与 hfs.json 全一致。
- 保留的离线测试：A4.1 队列源测试此前全部通过；A4.2 未改内核队列/仲裁源，
  不重跑未受影响测试。A4.2 新增的是实际镜像/真实 mount 证据；没有把旧的
  A4.1 真机数据挪作 A4.2。

## 5. 真机遥测与通信完整性

- 16:00:52.500 armed；16:00:52.821 bootloader_requested；16:01:00.322
  bootloader_verified；16:01:01.748 boot_result rc=0（唯一）。
- 通信：`io.jsonl` 3,676 对 + `status.jsonl` 1,535 对 = **5,211 对**
  request/verified_ack，request 1..5211 连续；另 32 个早期
  `resource_ack`（seq 1..32，index 0..31）逐条对应。无 pending/bad_response。
  1,366,032,384 B（5,211×256 KiB）有效 ACK；host 观察延迟 median 31 ms，
  p95 32 ms，max 141 ms。18 个 `ack_stats` 快照，最后 `sample_ms=262,917`。
- 最终快照：`phase5/device3/err0/verified32`, `md2_vfs=2`, `vfs=2`,
  `files_matched=84`, `mismatch=0`, `md2_errno=0`, `md3_errno=0`，
  `queue_full=timeout=bad_response=0`。
- md2：requests/grants 5059，completed 5058，failed 0，waits 3472（218,645,213 µs），
  peak 6。A4.1 的 4544/4543/waits2615 没有被破坏；增长主要来自本轮
  RM 诊断和挂载后的文件系统访问。
- md3：如上 §0；`md3_waits=6`（201,574 µs），`md3_peak=1`，全部 44 个 grant
  完成。md3 全生命周期为 33 次注册验证读 + 11 次注册后读；33→44。
  在达到 44 个请求后到最终样本不再增长——没有证据表明原版应用发现链
  持续访问了 `/Applications`。
- **双卷竞争（M5）**：md3 的 6 次 wait 是真实的双卷竞争（md3 队列深度
  最大 1，等待只能由 md2 占用产生）；期间 md2 waits 同时从 219 增至 412。
  md3 最终 44/44 完成且没有 timeout/rejected，故**未饿死**。但统计只给
  聚合计数，不给逐 grant 时序，因此真实机器上“每 3 个 md2 后 1 个 md3”的
  **严格序列仍未逐条验证**；3:1 的精确性仅有此前队列模拟测试的证据。

### 早期 RM 帧（host 秒为相对 boot_result）

| 帧 | host 收到区间 | 文本（去 status 空块后） |
|---|---|---|
| RM1 | 56.422–63.562 s | `RM1 md3-ready open=1 blocks=16384 rdev=1000003` |
| RM2 | 63.609–69.359 s | `RM2 mount-request md3 to /Applications ro` |
| RM2 | 69.703–73.484 s | `RM2 mount-ret=0 errno=0` |
| RM3 | 73.656–85.328 s | `RM3 vfs-ok dev=md3 path=/Applications ro=1 nosuid=1 nodev=1 noexec=1` |
| RM4 | 85.469–102.875 s | `RM4 file-ok path=Preferences.app/Info.plist bytes=2988 sha256=match` |

说明：status 文本块与普通 md2 数据区段 20016/20017 会交错；解码必须按既有
A4.1 规则丢弃 chunk>20001。保留普通区段时会把 RM2 的 `0` 误吞，看似
`mount-ret=` 为空；过滤后 18 帧 `errors=[]`，RM2 为完整的 `mount-ret=0 errno=0`。
这是采集格式的性质，不是挂载返回值缺失。

## 6. P1：lsd 现状与缺失证据

- A4.1：lsd 在 152.026—158.523 s 被看到（存在 6.497 s，state2/pid0，无真实 PID），
  这被保存为上一轮证据；A4.1 的 usermanagerd 还有 6 early/1 late。
- A4.2：S0 自 108.585 s 开始、最后 230.776 s，共 32 polls；
  `S0 l ... ever=0` 全部零；`Q5=198624,230776,32,0,0,0,0,2,0,0`。
  `S0 u` 有过 early exit（state2/pid0，first108.585-last138.592，30.007 s）；
  **该 S0 不能给出 lsd 的 PID 或退出原因**。没有 OSLog / launchd job status。
- 采样窗口的起点因 RM 状态流量被显著后移（A4.1 的 S0 起点 71.945 s，
  A4.2 为 108.585 s）。因此本轮结论只能是“观察窗口未见”，不能升级为
  “lsd 从未启动”。A4.1 的退出原因仍归为**缺失证据/未定**，本轮也没有
  证据可把其退出归因于 md3。
- P1 未通过；没有修改原版 lsd，也没有制造假服务。

## 7. P2/P3 当前状态

- 资源可达性：**通过**。md3 是真实 HFS 挂载，普通文件路径/大小/SHA 已核对。
  但是 LaunchServices 并未出现应用枚举流量（md3 最终计44后停止），没有
  原版 `lsd` 或 SpringBoard 消费该资源的新的有效证据；不能把 helper 的
  Info.plist 成功读等同于“原版应用已访问/桌面已显示”。
- SpringBoard：PID9 存活；S0 s state1，first108.585→last230.776，
  span122,191 ms，early_seen10/late_seen32，exits0。
- W1/W2（无 W3）：SpringBoard pageins 1706→2061、sent76→103、received16→16、
  CPU observer 38800→45944；W1 `waiting=1,uninterruptible=1`，
  W2 `waiting=3,uninterruptible=0`。backboardd 与 runningboardd 的所有
  计数 W1→W2 完全不变（backboardd 1096/62/26/11631，runningboardd
  931/79/30/10676）；usermanagerd 在 W1/W2 都 absent。
- D1/D2 完全相同：`fb_pub=1, surface_pub=1`，但 `opens,clients,
  surface_clients,attempts,creates,bb,sb,swaps,copies` 全 0。
  所以真实客户端连接/缓冲区创建/交换仍未发生，UI 仍未显示。

## 8. M0–M10 逐项结论

| 里程碑 | A4.2 结论 | 依据 |
|---|---|---|
| M0 串口/通信完整性 | **PASS** | 5,211 ACK pairs +32 resource_ack；连续、无 pending/bad；18快照 |
| M1 md2 只读缓存保持 | **PASS** | md2_vfs2、84 files/match、0 mismatch；5059 grants，0 failed/timeout |
| M2 md3 已注册且可打开 | **PASS** | phase5/device3/registration_errno0/verified32；RM1 `open=1 blocks=16384 rdev=1000003` |
| M3 md3 真实读取+只读挂载 | **PASS** | resource_read11、md3 bytes +34,816、first read75129、vfs2、RM2 ret0/RM3 vfs-ok |
| M4 普通文件路径/大小/SHA | **PASS** | `/Applications/Preferences.app/Info.plist` 2,988 B；SHA 比对 match；实际只读挂载 |
| M5 双卷竞争统计/3:1/无饥饿 | **部分通过** | 真实 md3 wait6/peak1、md2 同增；md3 44/44无饥饿；聚合数据不能证明严格逐 grant 3:1 |
| M6 lsd 实际 PID/退出原因 | **未通过（证据缺口）** | 本轮 S0 32 polls 无 lsd；A4.1 有存在但无 PID/退出原因；窗口后移 |
| M7 SpringBoard/守护进程等待诊断 | **PASS** | PID9存活、W1/W2、S0 s；有等待/页面IO/CPU计数 |
| M8 真实 IOSurface/FB客户端创建交换 | **未通过** | D1=D2：fb_pub1/surface_pub1，但 clients/opens/attempts/creates/swaps/copies全0 |
| M9 原版 SpringBoard 正常显示桌面 | **未通过** | 无可见界面/渲染证据；SpringBoard仍等待 |
| M10 Android自动恢复 | **PASS** | t0+343.25 s boot_completed1、新boot id、无持久写入 |

**最早未通过环节**：功能链上最早仍是 M6（lsd 生命周期不可见且原因未定）；
M5 无饥饿已证而严格 3:1 序列仍缺真机逐事件证据；M8/M9 未达到。md3 挂载
本身已不是失败点。

## 9. 证据文件与归因（防止误读）

- 真机证据：`outputs/resource-a42/{events.jsonl,timeline.jsonl,io.jsonl,
  status.jsonl,analysis.json,old-and-rm-frames.json,old-and-rm-parsed.json,
  gate.json,armed.json,boot-attempt.json,stdout.log,stderr.log}`。
- 证据唯一性：仅一份 `boot-result`，仅一份 armed，随后 passive Android
  recovery；16:06:24 的 `link_closed` 是 300 s试用结束后的端口消失，
  `pending=false`，不能当作此前传输坏包。
- `analysis.json` 的 `first_md3_ro_ms` 来自采样（78900），不是 RM2 精确
  mount 返回时刻；精确返回见该轮 RM2 `mount-ret=0 errno=0`。
- `ack_stats` 的全局 grant/完成计数是 host ACK 时读取的设备内序号；
  "final" 指最后收到的一个快照。md2 completed 5058 vs grants5059 表示有
  一条 grant 尚未在最后快照 seen complete（不等于 failed；failed=0）；
  不把这个差值描述成 84 个内容摘要——84 是 open/size bitmap，不是
  独立内容哈希。
- 未把任何旧轮（A4.1/LSD1）数据当成A4.2数据；A4.2 的 lsd/启动钩子未成功
  时没有添造 PID。

## 10. 复现/归档

- 代码与脚本：`work/a42/{houji-ram-data-init2.a42.c,patch-helper.py,
  install-hfs.py,build-root-lzma.py,verify-a42-root.py,preflight.py,gate.py,
  audit_after.py,evidence.py,pack_input.py,pack.sh,...}`。
- 预启动 manifest（32 项）：`outputs/resource-a42.sha256`。
- 报告与实机证据的哈希：`outputs/resource-a42/sha256.txt`；预启动32项 manifest 为
  `outputs/resource-a42.sha256`。镜像本体
  `outputs/resource-a42.img`，SHA-256 见 §4。
- 云端基线：仓库 `yang232138/houji-ios26-build`；内核基线 commit
  `2ac003ff624239acba2ac87f043e8c03d8c546b0`（本地 `89af7b6…` 同 tree），
  Actions run [`50982523335`](https://github.com/yang232138/houji-ios26-build/actions/runs/50982523335)
  成功。A4.2 未改内核源，未再触发云端构建。
- A4.2 归档提交：branch `ci/resource-a42`，commit
  [`c9aad39fec7580b272ea6ff967e0bac1833b5fc2`](https://github.com/yang232138/houji-ios26-build/commit/c9aad39fec7580b272ea6ff967e0bac1833b5fc2)
  （只增加 `ci/houji-resource-a42/**` 源码/脚本/报告/紧凑证据；未改动内核
  workflow 触发路径，因此没有新的 Actions 运行）。

## 11. 下一轮最小缺口

1. 先补 P1 的直接用户态证据（lsd 实际 PID/退出状态、launchd job 结果）
   并减少 RM 状态对 md2 的阻塞（本轮为 5 条 RM 花费约 46 s，重跑前可改为
   少量一次性编码/复用已有上报，避免把 S0 窗口推迟 36.6 s）。
2. P2 要证明的是 LaunchServices/SpringBoard 消费了 `/Applications` 资源，
   不是 helper 能读 Info.plist；后者已通过。检查为何挂载后 md3 在 44 个请求
   后无后续增长。
3. 图形链继续等待 M8/M9：D1/D2 的 clients/attempts/creates/swaps 仍全零。
