# U3.4 实现目录（离线源码与主机测试）

本目录只包含源码、脱敏清单、小型目录 overlay（tar）和主机测试结果。它
**不是**已部署的候选卷，也没有被编译进当前 XNU。U3.2 部署/Recovery 门禁
继续保持 **BLOCKED**；本轮没有启动手机、访问真实 UFS 或写入任何持久分区。

## 文件

| 文件 | 用途 |
|---|---|
| `seed_tool.py` | Data 路径分类、增量目录 overlay 构建、校验、tar 打包；`--apply` 只接受显式 `--disposable-copy` |
| `data-path-classification.json` / `.csv` | 对候选 System `var.skel` 与 Data 的脱敏逐路径分类；无设备 hash/GUID/完整镜像 |
| `u34-data-dirs.tar` | 103 个空目录 + 最后一个 21 字节 `.houji34-data-v1` marker（0:0 0600）；不包含文件种子内容，也不包含既有父目录 |
| `u34-data-dirs.manifest.json` | overlay 的逐项清单与几何背景 |
| `test_seed_tool.py` | 12 项合成树测试（分类、tar 影子父目录、重复应用、权限/属主错误、符号链接/路径逃逸、中断恢复等） |
| `test_hfsx_overlay.py` | 在 `/var/tmp` 创建 64 MiB 非日志式大小写敏感 HFSX，挂载、解包 overlay、校验、fsck、只读重挂载验证；结束后删除合成镜像 |
| `hfsx-synthetic-result.json` | 上述合成 HFSX 测试的脱敏结果 |
| `houji34-launch.c` | 建议的新 `/redwood/sbin/houji34-launch` 的 libmini syscall 适配器（静态 PID 1 调用） |
| `launch_policy.c` / `.h` | 可主机测试的 PID 1 策略：mode 0/1/2、等待设备、只允许 init ramfs 之上挂载、HFSX/设备/读写/大小写敏感与 marker 校验、失败停止 |
| `launch_host_test.c` | 178 项合成 ops 检查；不进行真实挂载 |
| `libmini/` | 从 hackios 引用的 MIT 许可 `mini.h`、`mini.c`、`start.S` 及许可证/来源说明 |
| `build_launcher.sh` | 主机构建与 Mach-O 审计。当前 LLVM `ld64.lld` 产物不满足静态 arm64e，不可部署（见下） |
| `launch-host-build.json` | 主机结构构建审计（未提交任何二进制） |
| `system-overlay/redwood/etc/rc` | 建议的一行 rc 替换：`exec /redwood/sbin/houji34-launch`；不包含 launchd/init 改动 |
| `data_store_policy.h` / `.cpp` | 仅主机策略：4 GiB window、manifest 几何、请求+授权门槛、SHNGDATA 恢复/不自动初始化、页/位图边界与失败封闭 |
| `data_store_host_test.cpp` | 212 项稀疏合成窗口测试；不触碰真实 UFS/RamBlock |
| `ramblock_ref/` | 未修改的通用 RamBlock `PersistOverlay.h`（BSD-2-Clause-Patent）及许可证/来源；不含 K80 物理地址、LBA 或 UFS 绑定 |
| `keybagd_static_check.py` | 读取候选 System 与私有同版 keybagd plist 的静态标签/Mach/Boot 任务/缓存条件检查；可复制到私有 overlay |
| `keybagd-static-result.json` | 548 个 LaunchDaemon、545 标签、1905 Mach 名称无冲突的脱敏静态结果 |
| `run_host_tests.sh` | 一键运行 Python/C/C++ 测试；root 且存在 `mkfs.hfsplus` 时追加 64 MiB 合成 HFSX 测试 |
| `.gitignore` | 忽略 `build/`、`__pycache__/` |

## 运行主机测试

在 Linux/WSL 中（合成 HFSX 测试需要 root 与 `hfsprogs`；不访问候选镜像）：

```bash
bash run_host_tests.sh
```

只编译/运行 C/C++：

```bash
gcc -std=c11 -O2 -Wall -Wextra -Werror -o /tmp/u34-launch-test launch_policy.c launch_host_test.c
/tmp/u34-launch-test
g++ -std=c++17 -O2 -Wall -Wextra -Werror -o /tmp/u34-data-test data_store_policy.cpp data_store_host_test.cpp
/tmp/u34-data-test
```

`seed_tool.py` 用法：

```bash
python3 seed_tool.py classify --system-root SYS --data-root DATA --json CLASSIFICATION.json --csv CLASSIFICATION.csv
python3 seed_tool.py build-overlay --classification CLASSIFICATION.json --out /var/tmp/u34-overlay --manifest MANIFEST.json
python3 seed_tool.py verify --base /var/tmp/u34-overlay --classification CLASSIFICATION.json
python3 seed_tool.py pack-tar --classification CLASSIFICATION.json --overlay /var/tmp/u34-overlay --out OVERLAY.tar
# 仅对合成/一次性目录树；绝不对冻结镜像、挂载点或手机设备运行
python3 seed_tool.py apply --base /var/tmp/DISPOSABLE --classification CLASSIFICATION.json --disposable-copy
```

`test_hfsx_overlay.py` 只创建自己的合成镜像，测试后删除。`--apply` 需要 root
属主测试，且 `--disposable-copy` 是防止误用候选/冻结挂载的显式确认。

## 启动器构建现状（重要）

`build_launcher.sh` 用 `clang` 编译 `arm64e-apple-ios26.0` 对象（对象头为
`ARM64 E PAC00`），但本机 `ld64.lld` 21.1.8 链接产物为 `ARM64 ALL`，并带
`LC_LOAD_DYLINKER (/usr/lib/dyld)`，不是静态、无 dyld 的 arm64e 可执行文件。
脚本会打印 `NOT_DEPLOYABLE`；设置 `REQUIRE_DEPLOYABLE=1` 会以非零退出。因此：

- 没有把任何启动器二进制放入提交或候选镜像；
- `system-overlay/` 只有一行 rc 文本，尚不构成可启动 overlay；
- 在具备合适 Apple ld64/Xcode 静态 arm64e 工具链、通过签名策略审查并在独立
  授权轮次真机验证前，启动链不可部署。

## 内核与运行时未实现部分（必须保留的阻塞）

- 当前 U3.1 内核只有只读 md4 根卷；没有 `NativeRamBlock`/Data 持久后端、
    houji UFS 写 transport、seed 嵌入/装载、`/dev/disk…` 设备发布，也没有
   `kern.houji34_data_mode` / `kern.houji34_data_device` sysctl。
- `data_store_policy.*` 是主机策略与格式/授权适配，不是已编译进 XNU 的驱动；
  没有实际读取种子/overlay 的启动路径，没有真实 Data 挂载。
- keybagd plist 只在私有 overlay（WSL 原生文件系统暂存，0:0 0644；或私有 tar），
  未提交原版 plist、未安装到任何候选卷。launchd 缓存缺失、运行时磁盘回退仍是
  UNKNOWN；`lsd.system` 的功能开关条件未改，也未强制开启。
- 没有启动手机；U3.2 部署与 Recovery 门禁均未解除。真实设备上的 HFSX 挂载、
  keybagd 服务、USB CDC 日志和全部 15 项场景的运行时结果均未验证。
