# STUN 服务器延迟测试工具

[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![平台](https://img.shields.io/badge/platform-Windows-blue.svg)]()
[![内置服务器](https://img.shields.io/badge/servers-439-orange.svg)]()

一次性并发测试全部公开免费 STUN 服务器，输出**延迟排名**，支持 **IPv4 / IPv6 / 域名**混合测与分开测。

纯 Python 标准库实现 STUN 协议（RFC 5389 / 8489），**不依赖任何第三方包**，已打包成免安装的单文件 exe。

> 439 个服务器一次跑完约 20 秒，其中 **402 个可用（可用率 92%）**。

---

## 快速开始

**不想装任何东西？** 直接下载 [STUN延迟测试.exe](STUN延迟测试.exe)（13 MB，免安装，双击即用）→ 点 **▶ 开始测试** → 20 秒出全量排名。

**想用命令行？**

```powershell
STUN延迟测试.exe --cli --samples 5 --dns 223.5.5.5,119.29.29.29
```

**想改代码？** 纯标准库，`pip install` 都不用：

```powershell
python src/stun_tester.py            # 图形界面
python src/stun_tester.py --cli      # 命令行
```

---

## 它解决什么问题

挑 STUN 服务器时，最容易踩的两个坑：

1. **延迟好看但不稳定** —— 早期版本只统计收到的响应，`stun.miwifi.com` 看着 78ms，实际丢包率 67%。现在丢包率单独成列，≥50% 直接标红并从推荐里剔除。
2. **协议族用错** —— 很多服务器同时有 A 和 AAAA 记录，只测 IPv4 会漏掉 IPv6 更快的路径。工具支持**混合测**和**按通道分开测**。

---

## 主要功能

| 功能 | 说明 |
|---|---|
| 全量并发探测 | 内置 439 个公开免费 STUN 服务器，64 线程并发，约 20 秒跑完 |
| **清单是活的** | 数据源 [pradt2/always-online-stun](https://github.com/pradt2/always-online-stun)（MIT）每小时自动校验一遍，收录的都是当场实测能响应 BINDING 请求的服务器 |
| **IPv4 / IPv6 / 域名混合测** | 列表里的三类条目可以在同一次测试里一起跑 |
| **按类型分开测** | 只测 IPv4 地址 / 只测 IPv6 地址 / 只测域名 |
| **按协议通道分开测** | 强制走 IPv4（域名只查 A 记录）或强制走 IPv6（域名只查 AAAA 记录） |
| 延迟排名 | 每个服务器采样 N 次，统计 最小 / 平均 / 最大 / 抖动 |
| **丢包率统计** | 区分「收到响应」与「超时」，≥50% 的服务器标红并从推荐中剔除 |
| 公网 IP 解析 | 解析 `XOR-MAPPED-ADDRESS`，显示你的真实出口 IP（IPv6 通道下显示 IPv6 出口） |
| 失败归因 | 区分「DNS 解析失败」和「无响应/超时」两类失败原因 |
| 报告导出 | CSV（Excel 直接打开）+ HTML（自带条形图，深色主题） |
| 一键配置 | 把最快且最稳的 3 个服务器导出成 WebRTC `iceServers` JSON |
| 自定义 DNS | 可指定国内 DNS（223.5.5.5 / 119.29.29.29），避开污染与劫持；AAAA 记录同样走指定 DNS |
| **手动改列表** | 内置「列表管理」窗口：文本编辑器直接改、快速添加、按类型从 GitHub 导入 |
| 随时中止 | 点「停止」约 0.3 秒内结束，已测出的结果全部保留 |

---

## 界面

顶部两个下拉控制测试范围，**两个维度可自由组合**：

| 下拉 | 选项 | 作用 |
|---|---|---|
| **条目** | 全部 / IPv4 地址 / IPv6 地址 / 域名 | 挑要测**哪些条目** |
| **通道** | 混合 / 仅 IPv4 / 仅 IPv6 | 决定**用什么协议去连** |

结果表带「类型」列，看得出每条走的是哪条路：

| 显示 | 含义 |
|---|---|
| `IPv4` | IPv4 字面量地址 |
| `IPv6` | IPv6 字面量地址 |
| `域名→IPv4` | 域名，解析到 A 记录 |
| `域名→IPv6` | 域名，解析到 AAAA 记录 |

完整说明见 **[使用说明.md](使用说明.md)**。

---

## 快速添加服务器

工具栏点「**列表管理**」→ 底部「快速添加」框里粘贴，点「添加」。以下写法都能自动识别：

```
stun.cloudflare.com:3478
https://stun.l.google.com:19302          ← 协议头自动剥掉
stun.nextcloud.com:443,                  ← 行尾标点自动去掉
[2606:4700:49::]:3478                    ← IPv6 带端口必须用方括号
stun.a.com:3478 stun.b.com:3478          ← 空格分隔的会自动拆成两条
```

认不出来的条目不会偷偷消失 —— 列表管理窗口和主界面都会明确列出「⚠ N 条无法识别，不会参与测试」，并提供一键清理。

---

## 命令行参数

```
--cli                 命令行模式（默认弹 GUI）
--list <文件>         指定服务器列表文件
--workers <n>         并发线程数（默认 64）
--samples <n>         每个服务器采样次数（默认 3）
--timeout <秒>        单次超时（默认 2.0）
--interval <秒>       采样间隔（默认 0.15）
--dns <列表>          指定 DNS，逗号分隔，如 223.5.5.5,119.29.29.29
--family <模式>       连接通道：all=混合 / ipv4=仅 IPv4 / ipv6=仅 IPv6
--kind <类型>         条目类型：all=全部 / ipv4=IPv4 地址 / ipv6=IPv6 地址 / domain=域名
--export-csv <文件>   导出 CSV
--export-html <文件>  导出 HTML 报告
--print-config        打印最快的 WebRTC 配置
--config-count <n>    配置里放几个服务器（默认 3）
--update-list         从网上更新服务器列表
```

```powershell
# 混合测全部
STUN延迟测试.exe --cli --samples 5 --export-html report.html

# 只测 IPv6 通道 (域名强制走 AAAA)
STUN延迟测试.exe --cli --family ipv6

# 只测 IPv6 字面量地址
STUN延迟测试.exe --cli --kind ipv6 --family ipv6
```

---

## 从源码打包

```powershell
pip install pyinstaller
python -m PyInstaller --noconfirm --onefile --windowed --name STUN延迟测试 src/stun_tester.py
```

---

## 实现要点

**STUN Binding Request**：20 字节报文头 = `type(0x0001) | length | magic cookie(0x2112A442) | 12 字节事务 ID`。

**响应解析**：校验 magic cookie 与事务 ID，然后遍历属性区，解析 `XOR-MAPPED-ADDRESS (0x0020)`。
注意地址属性布局是 `保留字节 | Family | X-Port | X-Address`——保留字节占 1 字节，Family 在偏移 1。

**迟到响应必须丢弃**：上一轮采样超时后，服务器的迟到响应仍会留在 socket 缓冲区里。
正确做法是循环收取，直到拿到事务 ID 与本轮匹配的响应。

**丢包率统计**：记录实际尝试次数与成功次数，丢包率 = (attempts - 成功数) / attempts。
实测公共 STUN 服务器普遍存在间歇性丢包（部分 33%~67%），只统计成功响应会严重高估可用性。

**快速取消**：任务队列改为「按需领取」模式 + socket 短超时轮询接收 + 可中断的 DNS 解析，
三者缺一不可。实测点击停止后约 **0.25 秒**结束（修复前 10.6 秒）。

**解析器宁可判为无效**：早期版本几乎不校验主机名，`https://x.com:3478` 会被「解析成功」成垃圾主机名，
文件里存得下但测速时 DNS 必然失败。现在解析前清洗（协议头/行内注释/行尾标点），解析后严格校验域名标签，
认不出来的条目会在界面上明确点名。

---

## 免责声明

本工具只发送标准 STUN Binding Request（20 字节，无属性、无凭据），不发送 TURN 分配请求，不中转任何媒体流量。
公开 STUN 服务器均无 SLA，请勿高频调用。

服务器清单来自 [pradt2/always-online-stun](https://github.com/pradt2/always-online-stun)（MIT 协议），
该项目的作者每小时自动校验一次清单并滚动更新，本工具只是拉取它现成的结果。

## License

MIT
