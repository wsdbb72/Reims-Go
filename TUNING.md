# 本机调优分支（tune/14600k）

这个分支只放**与本机硬件相关**的改动，全部以独立 commit 形式存在，便于跟随上游更新重放。

```
fork    : https://github.com/wsdbb72/Reims-Go
upstream: https://github.com/Nwflower/Reims-Go
branch  : tune/14600k
```

## 目标机器

| 项 | 值 |
|---|---|
| CPU | i5-14600K，6P(12T) + 8E = 14C/20T |
| 内存 | 32 GB DDR4，JEDEC 2400 / **实际 3600（XMP）** |
| 显卡 | RX 9070 GRE (1002:7550) + UHD 770 |
| 主板 | B760M，NVMe 梵想 S790E |
| 系统 | Windows 11，WHPX 可用 |

`reims-go doctor` 在本机的实测识别结果（正确）：

```
14C / 20T
P-Core 6 核，掩码 0xFFF（CPU 0-11）
E-Core 8 核（CPU 12-19）
```

## 跟随上游更新

```bash
./scripts/upstream-sync.sh check     # 看落后多少个提交
./scripts/upstream-sync.sh rebase    # 把本机提交 rebase 到最新上游
./scripts/upstream-sync.sh patches   # 重新生成 patches/*.patch
./scripts/upstream-sync.sh push      # 推到 fork
```

冲突只会出现在改过的文件上。改动尽量小、尽量集中，就是为了让 rebase 少冲突。

## 待验证的调优点（按收益/风险排序）

| # | 方向 | 现状 | 结论 | 状态 |
|---|---|---|---|---|
| 1 | vCPU 数量 | 8 vCPU 排在 12 个 P 线程 | 8 线程缩放 **7.72×（96%）**，无线程争抢，QEMU 仍余 4 线程 → 降到 6 只会掉吞吐 | ❌ 不采纳 |
| 2 | 线程归属 | vCPU 与 vGPU/IO 线程同掩码 | 由第 1 项可知尚有 4 线程余量，无需拆分 | ⏸ 暂不动 |
| 3 | CPU 模型 | `Skylake-Client-noTSX-IBRS`，仅到 AVX1 | 加 AVX2/FMA/BMI/SHA-NI 后 guest 正确识别，但 CPU 基准 **±0.9%（噪声）**，SHA-NI 未被 LibreSSL 利用 | ✅ 已启用（见下方说明） |
| 4 | 音频后端 | `dsound` | 未测（不影响主要体验） | ⏳ |
| 5 | 磁盘格式 | 已由 qcow2 改为 raw | 启动正常；但吞吐受同盘其他软件 I/O 干扰，无法给出可靠对比 | ✅ 已切换 |
| 6 | vGPU 日志 | `info` → `warn` | 消除每帧日志写入 | ✅ 已切换 |

不改的东西：`disk_cache = none` 已是正确值；SMBIOS 内存速度 3600 已是实测值（程序优先读
`ConfiguredMemorySpeed`，逻辑正确，无需改）。

## 度量方法

同一台虚拟机、同一套 macOS（26.7.3），通过 SSH 在 guest 内跑固定负载，逐项 A/B：

```sh
# CPU（单线程 + 多线程 AES）
openssl speed -seconds 3 aes-256-gcm
openssl speed -multi $(sysctl -n hw.ncpu) -seconds 3 aes-256-gcm

# 内存带宽
dd if=/dev/zero bs=1m count=4096 2>&1 | tail -1

# 磁盘（虚拟 NVMe，qcow2 cache=none）
dd if=/dev/zero of=/tmp/bench.bin bs=1m count=4096 2>&1 | tail -1
dd if=/tmp/bench.bin of=/dev/null bs=1m 2>&1 | tail -1
rm -f /tmp/bench.bin
```

每个配置至少测两轮，取第二轮的数值（第一轮受缓存影响）。

## 记录

| 日期 | 配置 | 单线程 AES | 8 线程 AES | 单线程 SHA256 | 8 线程 SHA256 | 磁盘写 |
|---|---|---|---|---|---|---|
| 2026-12-11 | 基线：8 vCPU / 16 GB / cache=none / Skylake 模型 | 1.85 GB/s | 14.29 GB/s | 0.59 GB/s | 3.36 GB/s | 681 MB/s |
| 2026-12-11 | 基线 + `cpu_flags` 加 AVX2/FMA/BMI1/BMI2/F16C/SHA-NI | 1.86 GB/s | 14.31 GB/s | 0.60 GB/s | — | 485 / 464 / 175 MB/s |

### 实验一结论：暴露 AVX2 等指令集

`vm.toml` 的 `cpu_flags` 增加 `+avx2,+bmi1,+bmi2,+fma,+f16c,+sha-ni` 后：

- 虚拟机**正常启动**，guest 内 `machdep.cpu.leaf7_features` 正确显示 `BMI1 AVX2 BMI2 SHA`
- 所有 CPU 基准**变化在 ±0.9% 以内**，即落在噪声范围
- SHA256 没有提升，因为 macOS 自带的 LibreSSL 3.3.6 不利用 SHA-NI 指令

结论：**保留该改动**（让 guest 看到真实指令集，更贴近本机，无回退、零代价），
但不要指望它带来跑分提升；真实收益只在大量使用 AVX2 的应用（视频编码、图像处理）上体现。

最终采用的值：

```toml
cpu_flags = "+ssse3,+sse4.1,+sse4.2,+popcnt,+avx,+avx2,+bmi1,+bmi2,+fma,+f16c,+aes,+xsave,+xsaveopt,+sha-ni,+movbe,+adx,+abm,+rdrand,+rdseed,check"
```

刻意**不**启用 `la57`（5 级页表）与 `pku`——这两项在 macOS 上会导致启动异常。
末尾的 `check` 要求 QEMU 校验每个标志在宿主 CPU 上真实存在，任何拼错或不支持的标志
会让虚拟机直接拒绝启动，属于安全的一侧。

验证：本机启动 12 秒进入系统，guest 内 `machdep.cpu.leaf7_features` 报告
`BMI1 AVX2 BMI2 RDSEED ADX SHA`。

### 实验二结论：磁盘吞吐不可用作 A/B 指标

同一配置连续三次测写入，得到 **485 / 464 / 175 MB/s**，波动幅度 2.8 倍。
原因是：

- 虚拟磁盘（qcow2）与系统盘同在 Fanxiang S790E 上，受系统 I/O 竞争影响
- 当天已对该盘写入约 90 GB 原始镜像并多次转换，**SLC 写缓存早已耗尽**，
  进入 TLC 直写状态，持续写入速度本就掉到 400–500 MB/s

因此磁盘数据**不能**用来评估配置改动，只能作为「今天盘很累」的参考。
若要稳定 I/O，需要一块独立 SSD；本机唯一另一块 SSD（WDC WDS100T2B0C）
已被 H: 存储空间占用，不是空闲资源。

### 实验三：qcow2 → raw 磁盘

复用了迁移过程中生成的 `disk.raw`（该镜像由虚拟机**干净关机**状态下转换，已校验：
GPT 签名 `EFI PART`、APFS 魔数 `NXSB` @0x20、容器 4096 × 20,996,093 = 85,999,996,928 字节）。

```toml
# vm.toml
disk        = "disk.raw"      # 原 disk.qcow2
disk_format = "raw"           # 原 qcow2
```

- 启动验证：**12 秒进入系统**，正常
- 收益：去掉 qcow2 的 CoW 与簇分配开销
- 代价：raw 预分配 256 GiB，`vm compact` 不再适用；回滚只需把上面两行改回
  `disk.qcow2` / `qcow2`（原文件保留）
- 同时把 `[logs] level` 从 `info` 降到 `warn`，消除每帧 vGPU 日志写入

### 实验四（重要结论）：磁盘测量被 Roon 污染

同一份 raw 配置，两次测量差异巨大：

| 时刻 | 后台负载 | 写入吞吐 |
|---|---|---|
| 06:22 | Roon 运行中 | 74 / 105 / 116 MB/s |
| 06:26 | Roon 已关闭 | 宿主机总写入仅 1 MB/s |

**结论：之前所有磁盘数字（681 / 485 / 464 / 175 MB/s）都不可比**，因为虚拟机与系统盘
共用同一块 NVMe，任何后台大量 I/O 都会直接压低 guest 的磁盘性能。

这对「为什么感觉卡」有直接解释力：**Roon 做曲库分析/扫描时，虚拟机磁盘会同步变慢**。
这不是配置问题，是物理层面的争用；可行的缓解只有把虚拟机磁盘放到独立设备上。

### 实验五：guest 内部审计（无配置可调的空间）

开机后持续观察约 4 分钟：

| 指标 | 过程 | 结论 |
|---|---|---|
| load average | 64.81 → 30.99 → 22.78 → **6.55** | 开机瞬时值，自行收敛 |
| WindowServer | 开机 83.5% → 稳态 **0.2%** | 144Hz 刷新率**不是**负担，无需改分辨率 |
| 最高 CPU 进程 | 2.4%（Electron） | 空闲无偷跑程序 |
| 当时唯一真凶 | `mdbulkimport` 34.9% / `corespotlightd` 22.9% | 迁移后的重索引，属正常行为 |
| swap | 0 使用 | 内存充足 |
| Time Machine 本地快照 | 无 | 无隐藏写放大 |
| `org.rdna4.*` 守护进程 | 4 个，0% CPU | 无 AMD GPU 也不崩，无害 |

结论：**guest 内部没有可回收的浪费**，空闲时总 CPU 占用仅 2–5%。

唯一保留的 guest 改动（虚拟机内休眠无意义，真触发会写 16 GB 镜像）：

```sh
sudo pmset -a hibernatemode 0 standby 0     # 回滚：hibernatemode 3 standby 1
```




### 基线解读（重要）

- **CPU 缩放 7.72/8 = 96%**：8 个 vCPU 在 12 个 P 线程上无线程争抢，QEMU 的 vGPU/I/O
  线程仍有约 4 个线程余量。「8 vCPU 挤在 6 个 P 核上」这个担心**不成立**，
  把 vCPU 降到 6 只会降低吞吐。
- 磁盘写 681 MB/s 是当前唯一明显的软点（物理盘顺序写可达 1.5 GB/s 以上），
  差值来自 qcow2 的 CoW 与元数据开销，值得单独验证 `aio` / `cache` / `discard` 组合。
- 单线程 AES 1.85 GB/s 已接近 14600K 原生水平，说明固定 Skylake CPU 模型对本项无影响。
  SHA256 0.59 GB/s 偏低，可能与未暴露 SHA-NI 有关（`cpu_flags` 仅到 AVX1），
  但对桌面场景影响有限。

