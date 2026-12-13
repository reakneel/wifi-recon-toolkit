# WiFi Recon Toolkit — Windows hardware-first rebuild

本分支从用户手动维护的 main v0.4.0 基线重新开发。当前首要目标是：**正确识别 Windows 实际网卡，并从所选网卡真实收到附近 AP 的无线管理帧。** 不把 UI、模块数量或 CI 通过等同于硬件可用。

## 已重做的底层链路

### 真实 Windows 网卡枚举
- 合并 Get-NetAdapter -IncludeHidden、Win32_NetworkAdapter、Get-PnpDevice -Class Net 三类记录。
- 通过 PnP Instance ID 和 Interface GUID 合并记录，保留 Windows 名称、设备描述、驱动状态、MAC、ifIndex、Interface GUID 和枚举来源。
- 显示禁用、断开、未连接的 PnP 设备，不把虚拟网卡误当作物理无线网卡。
- 不再将 AX200 或 AR9271 写死为应用默认设备。

### 两种真实扫描后端

**Windows WLAN 托管扫描**
- 只在所选网卡确实出现在 netsh wlan show interfaces 中时使用，并按 Interface GUID 精确匹配。
- 通过 Windows Native WLAN API 调用 WlanScan，注册 ACM 扫描完成通知，等待所选接口的 scan-complete 事件。
- 事件完成后调用 WlanGetNetworkBssList 读取该接口的 BSSID、RSSI、Link Quality、中心频率和 PHY 元数据。
- 扫描超时或失败时明确报错；不会把扫描前的 netsh 缓存伪装成本轮扫描结果。
- 适用于启用且由 Windows WLAN AutoConfig 管理的 AX200 等网卡。

**Npcap Monitor Mode 被动扫描**
- 当所选无线网卡没有 WLAN 托管接口时，自动模式转向 Npcap。
- 使用 Windows Interface GUID 映射到 TShark 的 NPF_{GUID}，不凭临时数字编号猜测接口。
- 通过 Npcap WlanHelper.exe 检查 Monitor Mode 能力、设置 Monitor Mode 和信道。
- 默认被动扫描 2.4 GHz 信道 1–14（受驱动/监管域限制的信道会跳过），每个可用信道驻留 1.5 秒；只解析 Beacon / Probe Response 的 SSID、BSSID、信道、频率和 Radiotap RSSI。
- 不发送探测帧、不注入、不去认证、不干扰网络。

## 你的硬件测试配置

- **Qualcomm Atheros AR9271（2.4 GHz）**：用户已确认芯片/设备支持 Monitor Mode；当前软件的 Windows + Npcap 实际捕获链路仍需验证。
- **Intel Wi-Fi 6 AX200**：用于 Windows WLAN 托管扫描；禁用时不会被当作可扫描接口。
- 若 AX200 保持禁用、AR9271 启用并处于 Monitor Mode，请在“Wi-Fi 发现”中选择 AR9271，扫描后端选“Npcap Monitor 被动扫描”或“自动选择”。

## 环境要求

- Windows 10 x64
- Python 3.11
- Windows PowerShell、CIM / PnP 服务
- 使用 WLAN 托管扫描时：WLAN AutoConfig 服务和启用的托管无线接口
- 使用 AR9271 Monitor Mode 时：Npcap、Wireshark/TShark，安装 Npcap 时必须启用 **Support raw 802.11 traffic (and monitor mode) for wireless adapters**；以管理员身份运行程序
- Npcap 的 WlanHelper.exe 通常位于 %SystemRoot%\System32\Npcap

## 安装与启动

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m wifi_recon.main
```

Monitor Mode 会改变所选网卡工作模式，并可能断开它的正常 Wi-Fi 连接。请只对自己拥有或获准测试的设备操作。

## 扫描结果规则

- 只有收到并解析到真实 BSSID / Beacon / Probe Response 才显示 AP 结果。
- 0 帧会明确显示 0 AP 和失败/不确定原因，不会伪造扫描结果。
- 被动 Monitor 扫描不会声称知道 AP 的认证方式或密码；这类字段显示“未采集”。
- 2.4 GHz 频道扫描结果仅覆盖实际监听窗口；不代表完整频谱测量或持续全时段发现。
- Windows WLAN 扫描可提供认证/加密字段；被动 Beacon 解析与托管扫描字段不可混为一谈。

## 当前开发边界

本分支当前优先修复 0.2 的硬件枚举和真实 AP 扫描，并补齐 0.3 的 Npcap 兼容性链路。0.4 的离线协议分析、0.5 历史审计、0.6 蓝牙/GPS/GeoJSON 将在真实硬件扫描链路验证后依序重做；当前不宣称这些阶段已重新验收。

## 自动化测试

```powershell
python -m compileall -q wifi_recon tests
python -m unittest discover -s tests -v
python -m build
```

Windows GitHub Actions 只验证可自动化的解析、路由、UI 结构和构建。它不能证明用户电脑上的 AR9271 驱动、Npcap raw 802.11、Monitor Mode 或实际 AP 接收已成功。实机证据以 HARDWARE-VALIDATION.md 记录为准。

## 安全边界

仅用于授权无线资产盘点与防御性审计。不实现 deauthentication、干扰、注入、凭据捕获或密码破解。
