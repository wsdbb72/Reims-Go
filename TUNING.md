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

| # | 方向 | 现状 | 收益预期 | 风险 | 状态 |
|---|---|---|---|---|---|
| 1 | vCPU 数量 | 8 vCPU 挤在 12 个 P 线程，QEMU vGPU/IO 线程只剩 4 线程余量 | vGPU 密集场景中高 | 低（仅配置） | 待测 |
| 2 | 线程归属 | vCPU 与 vGPU/IO 线程同掩码 | 中 | 低（代码） | 待测 |
| 3 | CPU 模型 | `Skylake-Client-noTSX-IBRS`，只暴露到 AVX1 | 高（AVX2/FMA） | 高（可能起不来） | 待测 |
| 4 | 音频后端 | `dsound` | 低（延迟） | 低 | 待测 |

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

### 基线解读（重要）

- **CPU 缩放 7.72/8 = 96%**：8 个 vCPU 在 12 个 P 线程上无线程争抢，QEMU 的 vGPU/I/O
  线程仍有约 4 个线程余量。「8 vCPU 挤在 6 个 P 核上」这个担心**不成立**，
  把 vCPU 降到 6 只会降低吞吐。
- 磁盘写 681 MB/s 是当前唯一明显的软点（物理盘顺序写可达 1.5 GB/s 以上），
  差值来自 qcow2 的 CoW 与元数据开销，值得单独验证 `aio` / `cache` / `discard` 组合。
- 单线程 AES 1.85 GB/s 已接近 14600K 原生水平，说明固定 Skylake CPU 模型对本项无影响。
  SHA256 0.59 GB/s 偏低，可能与未暴露 SHA-NI 有关（`cpu_flags` 仅到 AVX1），
  但对桌面场景影响有限。

