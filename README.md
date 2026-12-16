# WiFi Recon Toolkit — Windows hardware-first rebuild

目标不是提供一个只有界面的演示程序，而是从 Windows 实际硬件枚举出发，执行真实的 WLAN 扫描或 Npcap 被动接收，并把可验证的观测结果交给协议分析、历史审计和测绘模块。

> 当前版本号仍按既定路线维护；代码中存在某阶段的模块，不等于该阶段已通过验收。0.2 的真实网卡与 AP 发现是后续阶段的基础门槛，0.3–0.6 必须按顺序完成代码审查和自动化验证，不能因模块或 UI 已存在就跳过阶段门禁。

## 当前实现范围

### Windows 硬件枚举与 WLAN 扫描（0.1–0.2 基础）

应用合并 Windows 多个系统数据源：

- \`Get-NetAdapter -IncludeHidden\`
- \`Win32_NetworkAdapter\`
- \`Get-PnpDevice -Class Net\`
- \`Win32_PnPSignedDriver\`

硬件页展示 Windows 连接名称、InterfaceDescription、PnP FriendlyName、状态、MAC、ifIndex、Interface GUID、PnP Instance ID、驱动厂商/版本和枚举来源。物理属性未知时明确显示未知，不把未知设备猜成虚拟网卡。设备名称、GUID 和 MAC 不写死。

Windows Native WLAN 托管扫描路径：

- 只在所选网卡确实出现在 \`netsh wlan show interfaces\` 中时使用，并按 Interface GUID 精确匹配。
- 调用 \`WlanScan\`，注册 WLAN ACM scan-complete 通知，并等待所选接口的完成事件。
- 收到完成通知后才调用 \`WlanGetNetworkBssList\`。
- 从 BSS 记录读取 SSID、BSSID、RSSI、Link Quality、中心频率、PHY 和信息元素。
- 解析 RSN/WPA IE 中的 AKM 与 cipher；没有足够信息时显示 Unknown。
- 扫描超时/失败直接报错，不把扫描前缓存伪装成本轮结果。

Npcap Monitor Mode 被动扫描路径：

- 当所选网卡没有 Windows WLAN 托管接口时，自动模式可以转向 Npcap。
- 使用 Windows Interface GUID 精确匹配 TShark 的 NPF GUID，不凭临时数字编号猜测接口。
- 扫描前检查 Npcap \`Dot11Support=1\`、Npcap 服务运行状态、TShark 是否加载 Npcap runtime、管理员权限和 WlanHelper Monitor Mode 能力。
- 默认尝试 2.4 GHz 信道 1–14；受驱动或监管域限制的信道会记录为跳过。每个可用信道驻留 1.5 秒。
- 设置每个信道后读取驱动状态，只有回读与请求一致才开始监听。
- 只解析实际收到的 Beacon / Probe Response，包含 SSID、BSSID、信道、频率、Radiotap RSSI 和可用的 RSN/WPA 信息。
- 不发送探测帧、不注入、不去认证、不干扰网络。

### 0.3–0.6 阶段实现范围

以下是当前代码实现范围；自动化测试和目标 Windows 硬件验收仍需分别验证，不能互相替代：

- **0.3 Npcap 兼容性与实时被动捕获：** Dot11Support、驱动服务、Npcap runtime、NPF GUID 和 Monitor Mode 前置检查；抓包结果区分 validated / partial / inconclusive。
- **0.4 802.11 协议与射频分析：** 导入 PCAP/PCAPNG；解析全部可解码的 802.11 管理帧子类型计数，并独立解析 Beacon/Probe Response AP 清单；按实际观测呈现信道分布、Radiotap RSSI 摘要和协议层级。统计不冒充空口占用率。
- **0.5 历史数据库与防御性审计：** 本地 SQLite 按 BSSID 持久化首次/最近发现、扫描次数和逐次观测；规则覆盖开放网络、WEP、Legacy Privacy、TKIP、旧版 WPA、WPA2/WPA3 过渡模式及 WPA3 Enterprise Suite-B。未知字段不会被当作开放网络。
- **0.6 BLE/GPS/环境测绘：** Bleak Windows 后端被动接收 BLE 广播，保存服务 UUID、Manufacturer Data、Tx Power 和扫描模式；支持导入 NMEA RMC 日志及通过 USB/串口 GPS 实时读取有效 RMC fix；经用户确认后把 Wi-Fi/BLE 观测与 GPS fix 关联，并导出 GeoJSON。

实现完成不等于硬件验收完成。0.4–0.6 仍须通过统一 CI，并在目标 Windows 10 机器上分别验证 AR9271/Npcap、AX200 WLAN、BLE 适配器和实际 GPS 串口设备。

BLE 扫描不连接、不配对、不读取 GATT 特征。GPS 不自动读取系统位置。GeoJSON 包含精确坐标、SSID/BSSID 或 BLE 地址等信息，分享前请先检查。

## 目标硬件与 Windows 环境

- Windows 10 x64
- USB Wi-Fi adapter：Qualcomm Atheros AR9271，2.4 GHz。用户已独立确认设备支持 Monitor Mode；应用的 Npcap raw 802.11 接收链路仍需在目标 Windows 10 机器上验证。
- 内置 Wi-Fi adapter：Intel Wi-Fi 6 AX200 160MHz，用于 Windows WLAN 托管扫描；禁用时不会被当作可扫描接口。
- Python 3.11
- Windows PowerShell、CIM / PnP、WLAN AutoConfig
- Npcap、Wireshark/TShark；安装 Npcap 时必须启用 **Support raw 802.11 traffic (and monitor mode) for wireless adapters**
- Npcap 注册表 \`HKLM\SYSTEM\CurrentControlSet\Services\npcap\Parameters\Dot11Support=1\`
- Npcap 服务 \`npcap\` 必须运行；\`tshark -v\` 必须报告 Npcap version
- Monitor Mode 需要管理员权限；WlanHelper 通常位于 \`%SystemRoot%\System32\Npcap\`
- Bleak 使用 Windows WinRT BLE 后端；需要可用的 Windows Bluetooth 适配器和系统蓝牙服务

AX200 启用时应选择 AX200 执行 Windows WLAN 托管扫描。AR9271 专用于 Monitor Mode 时，应选择 AR9271 并使用 Npcap Monitor 被动扫描。不要仅凭芯片型号推断 Windows 驱动当前支持的能力。

## 安装与启动

\`\`\`powershell
py -3.11 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m wifi_recon.main
\`\`\`

Monitor Mode 会改变所选网卡工作模式，可能断开该网卡的正常 Wi-Fi 连接。请只对自己拥有或获准测试的设备操作。

## 数据与结果规则

- 只有实际收到并解析出 BSSID / Beacon / Probe Response 才显示 AP。
- Native WLAN API 扫描必须收到对应接口的完成通知；超时不返回旧缓存。
- 0 帧是 inconclusive/失败结果，不会伪造成功。
- 没有 RSN/WPA 或 Privacy 信息时，安全状态显示 Unknown；不会将缺失字段推断为 Open。
- RSSI 只在实际 Radiotap 或 Windows BSS 数据提供时展示。
- 信道统计是观测到的 AP/管理帧数量，不是频谱占用率。
- GPS 位置关联必须由用户确认；数据库和 GeoJSON 均为本地输出。

## 测试与打包

\`\`\`powershell
python -m compileall -q wifi_recon tests
python -m unittest discover -s tests -v
python -m build
python scripts/package_source.py
\`\`\`

Windows GitHub Actions 还会构建 PyInstaller Windows 应用目录、便携 ZIP 和 Inno Setup 安装包。CI 通过只能证明自动化环境中的代码和打包流程通过，不能证明目标电脑上的 AR9271 驱动、Npcap raw 802.11、AX200 扫描、BLE 广播或 GPS 数据源已成功。

硬件验证步骤和证据表见 \`HARDWARE-VALIDATION.md\`。正式交付前必须完成各里程碑代码门禁、Windows CI、EXE/安装包验证、文档和发布产物检查；目标硬件限制需如实记录，不能用 CI 结果替代。

## 安全边界

仅用于授权无线资产盘点与防御性审计。不实现 deauthentication、干扰、注入、凭据捕获或密码破解。
