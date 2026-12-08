# WiFi Recon Toolkit — dev0.6.0

Windows 桌面端无线环境盘点与防御性审计工具。当前开发分支基于用户在 `main` 上维护的 v0.4.0 基线，按既定路线补齐 0.2–0.6 阶段能力。此分支尚未完成用户 Windows 10 本地验收；**GitHub CI 不等于目标网卡的实机验证**。

## 阶段能力

### 0.2 — Windows WLAN API 与 AP 数据管理
- 通过 Windows WLAN 托管接口读取附近 AP。
- 按 BSSID 管理 AP，保留同 SSID 多 BSSID。
- 归一化 BSSID、信号、信道和频段字段。
- 会话库存记录首次发现、最近发现和扫描次数。
- 无 BSSID 记录只保留在最新一轮扫描，不伪造稳定身份。

### 0.3 — Npcap / TShark 被动捕获兼容性
- 只读检查 TShark 版本与抓包接口枚举。
- 对捕获结果给出 validated / partial / inconclusive 判定。
- 只有观察到 802.11 Beacon / Probe Response 及信道元数据，才算捕获链路获得有效证据。
- 0 帧结果是 inconclusive，不等于网卡不支持 Monitor Mode。

### 0.4 — 802.11 管理帧分析
- 解析 Beacon / Probe Response 元数据。
- 输出 AP、信道、Beacon 数量、Probe Response 数量。
- 汇总信号样本的最小值、最大值和平均值。
- 信道 AP 数与管理帧数是监听窗口观察值，**不是空口利用率或吞吐量**。

### 0.5 — 安全审计与历史数据库
- 使用本地 SQLite 保存扫描会话、AP 历史、观测字段和防御性审计结果。
- 按 BSSID 更新首次/最近发现和扫描次数。
- 历史记录和审计发现可本机查询。
- 不保存 Wi-Fi 密码、握手材料或其他凭据。

### 0.6 — 蓝牙、GPS 与无线环境测绘
- 读取 Windows PnP 已枚举的蓝牙设备；不主动配对，也不声称这是 BLE 广播扫描。
- 导入用户主动提供的 NMEA RMC GPS 日志；不自动读取系统定位权限或上传坐标。
- 用户明确确认后，将当前 AP 扫描与导入的 GPS 点关联。
- 从本地历史库导出 GeoJSON，坐标顺序遵循 GeoJSON 标准（经度、纬度）。

## 硬件角色

- **Qualcomm Atheros AR9271**：按用户实测确认支持 Monitor Mode；专用于 Npcap/TShark 被动捕获链路。
- **Intel AX200**：用于 Windows WLAN API 托管扫描；如当前禁用，0.2 实机扫描验收时需临时启用。
- Monitor Mode 与 Windows WLAN 托管扫描是两条不同链路。AR9271 处于 Monitor Mode 时，不应假设它能被 `netsh wlan` 作为托管扫描接口使用。

## Windows 运行

推荐 Python 3.11：

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m wifi_recon.main
```

也可以运行 `scripts\install.bat` 后运行 `scripts\start.bat`。

## 可选依赖
- Npcap（安装时启用 raw 802.11 / monitor 支持选项）
- Wireshark / TShark（需将 `tshark.exe` 加入 PATH）
- GPS 接收器导出的 NMEA RMC 文本日志（仅在使用 0.6 测绘功能时需要）

## 本地验证

```powershell
python -m compileall -q wifi_recon tests
python -m unittest discover -s tests -v
python -m pip install build
python -m build
python scripts/package_source.py
```

GitHub Actions 在 Windows runner 上执行编译、单元测试和 Python 包构建。它不能验证你的 AR9271 驱动、Npcap raw 802.11、AX200 WLAN 托管扫描、实际 GPS 数据或蓝牙设备枚举结果。

## 数据与隐私
- SQLite 默认保存在 `%LOCALAPPDATA%\WiFiReconToolkit\history.sqlite3`。
- GPS 位置只从用户主动导入的 NMEA 文件读取；位置关联操作需要用户明确确认。
- GeoJSON 可能包含精确位置和周边 SSID/BSSID。导出、分享前请先审查内容。
- 蓝牙清单仅读取 Windows 当前枚举到的设备，并仅展示设备 ID 尾码。

## 安全边界
本项目用于用户拥有或获准盘点的无线环境。功能限于被动接收、设备枚举、协议元数据解析和防御性审计；不实现 deauthentication、干扰、帧注入、凭据捕获、密码破解、主动蓝牙配对或对第三方设备的攻击。

## 本地验收状态
0.2–0.6 的代码与自动化测试正在开发分支持续集成。Windows 10 + AR9271 / AX200 的硬件验收、Npcap Monitor Mode 实际帧接收、GPS 输入设备验证和最终用户验收仍待在目标机器上完成。请使用仓库中的 `HARDWARE-VALIDATION.md` 和 `LOCAL-ACCEPTANCE-0.6.md` 记录实测结果。
