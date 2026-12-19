# BlueHunt · 蓝队主机深度入侵检测工具

BlueHunt 是一套面向 **Linux / Windows 主机**的只读安全排查工具，适用于攻防演习、应急响应和日常安全检查场景。工具通过系统化的本地采集与规则研判，帮助蓝队和应用系统、网络运维人员快速确认主机是否存在可疑账号、异常进程、恶意持久化、Webshell、Rootkit、异常网络连接等攻击痕迹，并在排查结束后自动生成便于阅读、归档和溯源的排查报告。

> 工具坚持**只读采集**原则，不对目标主机做任何修改。检测结论基于特征与规则研判，可能存在误报或漏报，请结合业务实际与人工分析综合判定。

## 主要特性

- **9 大检测模块，共 45 项检查**：系统信息、账号与认证、进程与内核/驱动、网络连接与端口、持久化与自启动、文件系统与 Webshell / Web 安全、Rootkit 与隐藏痕迹、日志与命令历史、安全基线配置。
- **多种运行模式**：支持 `quick` 快速、`standard` 标准、`full` 深度三档模式，兼顾排查速度与覆盖范围。
- **自动生成报告**：输出 HTML 可视化报告、TXT 文字摘要、JSON 机器可读结果，以及原始证据目录（evidence）和排查命令日志（commands.log）。
- **风险分级研判**：按高危 / 中危 / 低危 / 提示分级展示发现项，并给出处置建议。
- **双平台支持**：Linux 提供单文件 Bash 脚本；Windows 提供图形界面（WinForms）及命令行（`-Cli`）两种使用方式。
- **可追溯、可复核**：每条发现项附带命中证据与执行过的排查命令，便于人工复核和二次取证。

## 仓库结构

```text
bluehunt/
├── README.md
├── Linux/
│   ├── bluehunt.sh                                  # Linux 版主程序（Bash 单文件脚本）
│   ├── 蓝队主机深度入侵检测工具使用说明手册-Linux.docx # Linux 版使用说明手册
│   ├── 示例排查报告.html                             # Linux 示例 HTML 报告
│   ├── 示例排查报告摘要.txt                           # Linux 示例文字摘要
│   └── bluehunt_localhost.localdomain_20261217_151938/ # Linux 示例输出目录
│       ├── report.html / report.txt / report.json
│       ├── commands.log
│       └── evidence/                                # 原始采集证据
└── Windows/
    ├── 蓝队主机深度入侵检测工具使用说明手册-Windows.docx # Windows 版使用说明手册
    ├── 示例排查报告.html                             # Windows 示例 HTML 报告
    ├── 示例排查报告摘要.txt                           # Windows 示例文字摘要
    └── BlueHuntWin/
        ├── BlueHuntWin.exe                          # 图形界面启动器（管理员权限）
        ├── BlueHuntWin.ps1                          # Windows 版核心程序（PowerShell + WinForms）
        ├── BlueHuntWin.ico                          # 工具图标
        ├── 蓝队主机深度入侵检测工具.lnk              # 带图标的快捷方式
        └── desktop.ini                              # 文件夹图标配置
```

> 说明：`Windows/BlueHuntWin` 下的 `.lnk` 与 `desktop.ini` 为 Windows 本地快捷方式和文件夹外观配置文件，包含创建时的本地路径，迁移到其他目录或其他主机后可直接运行 `BlueHuntWin.exe` 或 `BlueHuntWin.ps1`。

## 快速开始

### Linux

运行环境要求：Linux 主机，Bash 4.0 及以上；建议使用 `root` 权限执行以获得完整排查结果。

```bash
cd Linux

# 查看帮助
bash bluehunt.sh -h

# 标准排查（默认模式，约 1~3 分钟）
sudo bash bluehunt.sh

# 快速排查
sudo bash bluehunt.sh -m quick

# 深度排查并指定报告输出目录
sudo bash bluehunt.sh -m full -o /root/bluehunt_report
```

排查完成后，按脚本提示进入生成的 `bluehunt_<主机名>_<时间戳>` 目录，重点查看 `report.html`（完整报告）和 `report.txt`（文字摘要）。

### Windows

运行环境要求：Windows 10 / 11，系统自带 Windows PowerShell 5.1。

**图形界面方式（推荐）**

1. 进入 `Windows\BlueHuntWin` 目录；
2. 双击 `BlueHuntWin.exe`（或带图标的快捷方式 `蓝队主机深度入侵检测工具.lnk`）；
3. 程序会通过 UAC 请求管理员权限，按界面提示选择排查模式、关注天数、日志天数和输出目录；
4. 点击「开始排查」，完成后点击「打开报告」查看 HTML 报告。

**命令行方式**

```powershell
cd Windows\BlueHuntWin

# 标准排查
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\BlueHuntWin.ps1 -Cli -Mode standard

# 指定输出目录
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\BlueHuntWin.ps1 -Cli -Mode standard -OutputDir D:\BlueHuntReports

# 查看检查项说明
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\BlueHuntWin.ps1 -ListChecks
```

Windows 版支持 `quick` / `standard` / `full` 三种模式，并支持 `-WatchDays`、`-LogDays`、`-WebRoot` 等参数，具体说明见使用说明手册。

## 报告说明

每次排查将生成一个独立的结果目录（命名形如 `bluehunt_<主机名>_<时间戳>`），包含：

| 文件 / 目录 | 说明 |
| --- | --- |
| `report.html` | 可视化 HTML 完整报告，含概览、风险发现项、检查项结果及命令清单 |
| `report.txt` | 文字摘要报告，便于终端查看与快速归档 |
| `report.json` | 结构化 JSON 结果，便于二次处理或对接其他平台 |
| `commands.log` | 本次排查实际执行的命令记录，便于复核与追溯 |
| `evidence/` | 原始采集证据文件（如账号、进程、网络、日志、持久化等采集结果） |

## 使用说明手册

- [蓝队主机深度入侵检测工具使用说明手册-Linux.docx](Linux/蓝队主机深度入侵检测工具使用说明手册-Linux.docx)
- [蓝队主机深度入侵检测工具使用说明手册-Windows.docx](Windows/蓝队主机深度入侵检测工具使用说明手册-Windows.docx)

手册中详细说明了工具设计思路、检测项清单、执行命令、结果研判方式、报告说明及常见问题。

## 使用声明

1. 本工具仅用于**已获得合法授权的**安全自查、攻防演习、应急响应和安全运维工作；
2. 请勿将本工具用于未经授权的系统或生产环境；
3. 工具执行的是只读排查命令，但仍建议在网络与业务低峰期执行；
4. 示例报告与示例输出目录中的主机名、路径、网络信息等均为测试数据，仅用于展示报告格式与效果。

## 版本

- 当前版本：`v1.0.0`
- 语言构成：Linux 版为 Bash Shell；Windows 版核心逻辑与界面为 PowerShell 5.1 + .NET WinForms，启动器为 C#（.NET Framework 4 WinForms），报告为 HTML / CSS / JavaScript。