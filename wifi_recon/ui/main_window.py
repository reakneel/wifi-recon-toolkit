from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QHeaderView, QHBoxLayout, QLabel, QMainWindow,
    QMessageBox, QPushButton, QSpinBox, QStatusBar, QTabWidget, QTableWidget,
    QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)

from wifi_recon.core.audit import classify_security
from wifi_recon.services.capture_validation import evaluate_capture_metadata, inspect_capture_stack
from wifi_recon.services.diagnostics import collect_diagnostics
from wifi_recon.services.history_store import HistoryStore
from wifi_recon.services.bluetooth_inventory import scan_nearby_ble
from wifi_recon.services.gps_nmea import (
    list_gps_serial_ports, parse_nmea_file, read_gps_serial,
)
from wifi_recon.services.geojson_export import export_geojson
from wifi_recon.services.hardware import enumerate_windows_adapters
from wifi_recon.services.pcap_review import (
    capture_passive_80211, list_capture_interfaces,
)
from wifi_recon.services.radio_analysis import analyze_80211_capture
from wifi_recon.services.windows_wifi import AccessPointInventory, scan_wifi


class Worker(QObject):
    finished = Signal(object)
    failed = Signal(str)
    progress = Signal(str)

    def __init__(self, fn, with_progress: bool = False):
        super().__init__()
        self.fn = fn
        self.with_progress = with_progress

    def run(self):
        try:
            result = self.fn(self.progress.emit) if self.with_progress else self.fn()
            self.finished.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self._busy = False
        self.adapters: list[dict] = []
        self.scan_rows: list[dict] = []
        self.ap_inventory = AccessPointInventory()
        self.capture_interfaces: list[dict] = []
        self.latest_scan_rows: list[dict] = []
        self.bluetooth_rows: list[dict] = []
        self.gps_fixes: list[dict] = []
        self.last_history_session: str | None = None
        self.history_store_error = ""
        try:
            self.history_store = HistoryStore()
        except Exception as exc:
            self.history_store = None
            self.history_store_error = str(exc)
        self.setWindowTitle("WiFi Recon Toolkit · Windows")
        self.resize(1360, 900)
        self.setStyleSheet("""
            QMainWindow, QWidget { background:#0d1117; color:#e6edf3; }
            QTabWidget::pane { border:1px solid #2b3441; }
            QTabBar::tab { background:#161b22; color:#9aa7b4; padding:11px 18px; }
            QTabBar::tab:selected { color:#4dd0e1; border-bottom:2px solid #4dd0e1; }
            QPushButton { background:#1c2836; border:1px solid #344354; border-radius:6px; padding:9px 14px; color:#e6edf3; }
            QPushButton:hover { border-color:#4dd0e1; }
            QTextEdit, QTableWidget, QComboBox { background:#111820; border:1px solid #2b3441; gridline-color:#2b3441; padding:4px; }
            QHeaderView::section { background:#1c2230; color:#aab7c4; padding:7px; border:0; }
            QLabel#muted { color:#8b98a5; }
        """)
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)
        self._dashboard()
        self._discovery()
        self._packet()
        self._diagnostics()
        self._history()
        self._environment_map()
        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("启动中 · 正在枚举 Windows 网络设备")
        self._refresh_adapters()

    def _dashboard(self):
        widget, layout = QWidget(), QVBoxLayout()
        title = QLabel("WiFi Recon Toolkit")
        title.setStyleSheet("font-size:26px;font-weight:700;color:#4dd0e1")
        layout.addWidget(title)
        layout.addWidget(QLabel("Windows 真实网卡枚举 · WLAN 托管扫描 · Npcap 802.11 被动发现"))
        self.hardware_summary = QLabel("尚未完成硬件枚举")
        self.hardware_summary.setWordWrap(True)
        self.hardware_summary.setObjectName("muted")
        layout.addWidget(self.hardware_summary)
        refresh = QPushButton("刷新真实网卡")
        refresh.clicked.connect(self._refresh_adapters)
        layout.addWidget(refresh)
        layout.addWidget(QLabel(
            "本程序不预设网卡型号。所有设备名称、驱动描述、MAC、GUID 和状态均从当前 Windows 系统读取。"
        ))
        layout.addStretch()
        widget.setLayout(layout)
        self.tabs.addTab(widget, "概览")

    def _discovery(self):
        widget, layout = QWidget(), QVBoxLayout()
        controls = QHBoxLayout()
        self.adapter_combo = QComboBox()
        self.adapter_combo.setMinimumWidth(430)
        self.backend_combo = QComboBox()
        self.backend_combo.addItem("自动选择（优先 WLAN，否则 Monitor）", "auto")
        self.backend_combo.addItem("Windows WLAN 托管扫描", "managed")
        self.backend_combo.addItem("Npcap Monitor 被动扫描", "monitor")
        refresh = QPushButton("刷新网卡")
        refresh.clicked.connect(self._refresh_adapters)
        scan = QPushButton("扫描附近 Wi-Fi")
        scan.clicked.connect(self._start_wifi_scan)
        export = QPushButton("导出 AP CSV")
        export.clicked.connect(self._export_scan)
        controls.addWidget(QLabel("真实无线网卡"))
        controls.addWidget(self.adapter_combo, 2)
        controls.addWidget(self.backend_combo)
        controls.addWidget(refresh)
        controls.addWidget(scan)
        controls.addWidget(export)
        layout.addLayout(controls)

        layout.addWidget(QLabel("Windows 实际枚举到的网络设备（包含禁用设备和 PnP 设备）"))
        self.adapter_table = QTableWidget(0, 9)
        self.adapter_table.setHorizontalHeaderLabels([
            "Windows 名称", "设备/驱动描述", "状态", "MAC", "Interface GUID",
            "ifIndex", "PnP Instance ID", "驱动厂商 / 版本", "类型 / 枚举来源",
        ])
        self.adapter_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.adapter_table.horizontalHeader().setStretchLastSection(True)
        self.adapter_table.setMaximumHeight(230)
        layout.addWidget(self.adapter_table)

        layout.addWidget(QLabel("附近 AP（托管扫描或实际接收到的 Beacon / Probe Response）"))
        self.table = QTableWidget(0, 13)
        self.table.setHorizontalHeaderLabels([
            "SSID", "BSSID", "信号", "信道", "频段", "Beacon", "Probe Response",
            "认证", "加密", "风险", "扫描后端", "观察时间（UTC）", "新鲜度",
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table)
        layout.addWidget(QLabel("本次扫描原始结果 / 后端诊断"))
        self.scan_log = QTextEdit()
        self.scan_log.setReadOnly(True)
        self.scan_log.setMaximumHeight(110)
        layout.addWidget(self.scan_log)
        widget.setLayout(layout)
        self.tabs.addTab(widget, "Wi-Fi 发现")

        self.audit = QTextEdit()
        self.audit.setReadOnly(True)
        self.audit.setMaximumHeight(130)
        layout.addWidget(QLabel("防御性安全提示"))
        layout.addWidget(self.audit)

    def _packet(self):
        widget, layout = QWidget(), QVBoxLayout()
        controls = QHBoxLayout()
        open_button = QPushButton("导入 PCAP / PCAPNG")
        open_button.clicked.connect(self._open_capture)
        enum_button = QPushButton("枚举 Npcap 接口")
        enum_button.clicked.connect(lambda: self._async(list_capture_interfaces, self._show_capture_interfaces))
        preflight_button = QPushButton("检查 Npcap / Monitor Mode")
        preflight_button.clicked.connect(lambda: self._async(inspect_capture_stack, self._show_capture_validation))
        self.capture_interface_combo = QComboBox()
        self.capture_interface_combo.setMinimumWidth(500)
        self.capture_duration = QSpinBox()
        self.capture_duration.setRange(5, 300)
        self.capture_duration.setValue(30)
        self.capture_duration.setSuffix(" 秒")
        self.capture_channel_combo = QComboBox()
        for channel in range(1, 15):
            self.capture_channel_combo.addItem(f"信道 {channel}", channel)
        self.capture_channel_combo.setCurrentIndex(5)
        capture_button = QPushButton("保存被动抓包")
        capture_button.clicked.connect(self._start_passive_capture)
        controls.addWidget(open_button)
        controls.addWidget(enum_button)
        controls.addWidget(preflight_button)
        controls.addWidget(QLabel("Npcap 接口"))
        controls.addWidget(self.capture_interface_combo, 2)
        controls.addWidget(self.capture_duration)
        controls.addWidget(self.capture_channel_combo)
        controls.addWidget(capture_button)
        layout.addLayout(controls)
        self.capture_interfaces_output = QTextEdit()
        self.capture_interfaces_output.setReadOnly(True)
        self.capture_interfaces_output.setMaximumHeight(120)
        layout.addWidget(self.capture_interfaces_output)
        self.pcap = QTextEdit()
        self.pcap.setReadOnly(True)
        self.pcap.setPlaceholderText("被动捕获的 Beacon / Probe Response 结果和离线 PCAP 统计会显示在这里。")
        layout.addWidget(self.pcap)
        widget.setLayout(layout)
        self.tabs.addTab(widget, "数据包分析")

    def _diagnostics(self):
        widget, layout = QWidget(), QVBoxLayout()
        controls = QHBoxLayout()
        refresh = QPushButton("枚举真实网卡")
        refresh.clicked.connect(self._refresh_adapters)
        run = QPushButton("运行驱动 / Npcap 诊断")
        run.clicked.connect(lambda: self._async(collect_diagnostics, self._show_diagnostics))
        export = QPushButton("导出诊断报告 JSON")
        export.clicked.connect(self._export_diagnostics)
        export.setEnabled(False)
        self.export_diagnostics_button = export
        controls.addWidget(refresh)
        controls.addWidget(run)
        controls.addWidget(export)
        controls.addStretch()
        layout.addLayout(controls)
        self.diag = QTextEdit()
        self.diag.setReadOnly(True)
        layout.addWidget(self.diag)
        widget.setLayout(layout)
        self.tabs.addTab(widget, "硬件诊断")

    def _history(self):
        widget, layout = QWidget(), QVBoxLayout()
        controls = QHBoxLayout()
        refresh = QPushButton("刷新历史记录")
        refresh.clicked.connect(self._refresh_history)
        controls.addWidget(refresh)
        controls.addStretch()
        layout.addLayout(controls)
        layout.addWidget(QLabel("本地 SQLite AP 历史（按 BSSID 合并，保留首次/最近发现与扫描次数）"))
        self.history_table = QTableWidget(0, 8)
        self.history_table.setHorizontalHeaderLabels([
            "SSID", "BSSID", "RSSI", "信道", "频段", "扫描次数", "首次发现", "最近发现",
        ])
        self.history_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.history_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.history_table)
        layout.addWidget(QLabel("历史防御性审计发现"))
        self.history_findings = QTextEdit()
        self.history_findings.setReadOnly(True)
        layout.addWidget(self.history_findings)
        widget.setLayout(layout)
        self.tabs.addTab(widget, "历史数据库")

    def _refresh_history(self):
        if not self.history_store:
            self.history_findings.setPlainText(
                f"本地历史数据库不可用：{self.history_store_error or '初始化失败'}"
            )
            return
        try:
            access_points = self.history_store.list_access_points()
            self.history_table.setRowCount(len(access_points))
            for index, row in enumerate(access_points):
                values = [
                    row.get("ssid"), row.get("bssid"), row.get("last_signal_dbm"),
                    row.get("last_channel_num"), row.get("band"), row.get("scan_count"),
                    row.get("first_seen"), row.get("last_seen"),
                ]
                for column, value in enumerate(values):
                    self.history_table.setItem(index, column, QTableWidgetItem(str(value or "")))
            findings = self.history_store.list_findings()
            lines = [f"历史审计发现：{len(findings)} 条"]
            for item in findings:
                lines.append(
                    f"{item['severity']} | {item.get('ssid') or ''} | {item['bssid']} | "
                    f"{item['label']} | {item['advice']} | {item['created_at']}"
                )
            self.history_findings.setPlainText("\n".join(lines))
            self.statusBar().showMessage(
                f"历史数据库已刷新 · {len(access_points)} 个 BSSID · {len(findings)} 条审计发现"
            )
        except Exception as exc:
            self.history_findings.setPlainText(f"读取历史数据库失败：{exc}")

    def _environment_map(self):
        widget, layout = QWidget(), QVBoxLayout()
        controls = QHBoxLayout()
        ble_button = QPushButton("扫描附近 BLE（被动广播）")
        ble_button.clicked.connect(self._start_ble_scan)
        nmea_button = QPushButton("导入 NMEA GPS 日志")
        nmea_button.clicked.connect(self._import_nmea)
        refresh_gps_button = QPushButton("刷新 GPS 串口")
        refresh_gps_button.clicked.connect(self._refresh_gps_ports)
        self.gps_port_combo = QComboBox()
        self.gps_port_combo.setEditable(True)
        self.gps_port_combo.setMinimumWidth(130)
        self.gps_port_combo.setPlaceholderText("COM3")
        self.gps_baud_combo = QComboBox()
        for baud in (4800, 9600, 19200, 38400, 57600, 115200):
            self.gps_baud_combo.addItem(str(baud), baud)
        self.gps_baud_combo.setCurrentText("9600")
        live_gps_button = QPushButton("读取实时 GPS 定位")
        live_gps_button.clicked.connect(self._read_live_gps)
        export_button = QPushButton("关联当前扫描并导出 GeoJSON")
        export_button.clicked.connect(self._geotag_and_export)
        controls.addWidget(ble_button)
        controls.addWidget(nmea_button)
        controls.addWidget(refresh_gps_button)
        controls.addWidget(self.gps_port_combo)
        controls.addWidget(self.gps_baud_combo)
        controls.addWidget(live_gps_button)
        controls.addWidget(export_button)
        layout.addLayout(controls)

        layout.addWidget(QLabel("GPS 位置（来自导入的 NMEA 日志或实时串口 RMC 定位）"))
        self.gps_fix_combo = QComboBox()
        self.gps_fix_combo.setMinimumWidth(500)
        layout.addWidget(self.gps_fix_combo)
        self.gps_status = QLabel("尚未取得 GPS 定位。实时 GPS 需要 USB/串口 GPS 接收器并且有有效定位。")
        layout.addWidget(self.gps_status)

        layout.addWidget(QLabel("附近 BLE 广播设备（被动接收；不会连接或配对）"))
        self.ble_table = QTableWidget(0, 8)
        self.ble_table.setHorizontalHeaderLabels([
            "设备名称", "BLE 地址", "RSSI", "Service UUID", "Manufacturer Data",
            "Tx Power", "扫描模式", "观察时间（UTC）",
        ])
        self.ble_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.ble_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.ble_table)

        self.environment_log = QTextEdit()
        self.environment_log.setReadOnly(True)
        self.environment_log.setPlaceholderText("BLE 扫描结果、NMEA 导入报告和测绘导出状态。")
        layout.addWidget(self.environment_log)
        widget.setLayout(layout)
        self.tabs.addTab(widget, "无线环境测绘")

    def _start_ble_scan(self):
        self.bluetooth_rows = []
        self.ble_table.setRowCount(0)
        self.environment_log.setPlainText("正在进行 8 秒 BLE 被动广播扫描……")
        self._async(lambda: scan_nearby_ble(8.0), self._show_ble_scan)

    def _show_ble_scan(self, rows: list[dict]):
        self.bluetooth_rows = [dict(row) for row in rows]
        self.ble_table.setRowCount(len(rows))
        for index, item in enumerate(rows):
            manufacturer = item.get("manufacturer_data") or {}
            values = [
                item.get("name"), item.get("address"), item.get("rssi"),
                ", ".join(item.get("service_uuids") or []),
                "; ".join(f"{key}={value}" for key, value in sorted(manufacturer.items())),
                item.get("tx_power"), item.get("scan_mode"), item.get("observed_at"),
            ]
            for column, value in enumerate(values):
                self.ble_table.setItem(index, column, QTableWidgetItem(str(value or "")))
        self.environment_log.setPlainText(
            f"被动 BLE 扫描完成：发现 {len(rows)} 个广播地址。\n"
            "没有建立连接、配对或读取 GATT 特征。"
        )
        self.statusBar().showMessage(f"BLE 被动扫描完成 · {len(rows)} 个设备")

    def _refresh_gps_ports(self):
        try:
            ports = list_gps_serial_ports()
            current = self.gps_port_combo.currentText().strip()
            self.gps_port_combo.clear()
            for item in ports:
                self.gps_port_combo.addItem(
                    f"{item['device']} · {item['description']}", item["device"]
                )
            if current:
                self.gps_port_combo.setEditText(current)
            elif ports:
                self.gps_port_combo.setCurrentIndex(0)
            self.environment_log.setPlainText(
                "GPS 串口枚举完成：\n" + "\n".join(
                    f"{item['device']} · {item['description']}" for item in ports
                ) if ports else "没有枚举到串口设备。可手动输入 COM 端口。"
            )
        except Exception as exc:
            self._error(f"枚举 GPS 串口失败：{exc}")

    def _read_live_gps(self):
        port = self.gps_port_combo.currentData() or self.gps_port_combo.currentText().split(" · ", 1)[0].strip()
        baud = self.gps_baud_combo.currentData() or 9600
        self.environment_log.setPlainText(
            f"正在从 {port or '未指定端口'} 读取实时 NMEA RMC，等待有效定位……"
        )
        self._async(
            lambda: read_gps_serial(port, baudrate=baud, timeout_seconds=20.0),
            self._show_live_gps_fix,
        )

    def _show_live_gps_fix(self, fix: dict):
        self.gps_fixes = [dict(fix)]
        self.gps_fix_combo.clear()
        label = (
            f"{fix['observed_at']} · {fix['latitude']:.6f}, "
            f"{fix['longitude']:.6f} · 实时串口"
        )
        self.gps_fix_combo.addItem(label, fix)
        self.gps_status.setText(
            f"实时 GPS 定位成功 · {fix.get('serial_port')} @ {fix.get('baudrate')} · "
            f"{fix['latitude']:.6f}, {fix['longitude']:.6f} · {fix['observed_at']}"
        )
        self.environment_log.setPlainText(
            "实时 NMEA RMC 定位已通过校验和及坐标范围验证。\n"
            f"串口：{fix.get('serial_port')} · 波特率：{fix.get('baudrate')}\n"
            f"UTC：{fix['observed_at']}\n"
            f"坐标：{fix['latitude']:.6f}, {fix['longitude']:.6f}\n"
            "位置将在用户确认后关联到当前 Wi-Fi / BLE 观测。"
        )
        self.statusBar().showMessage("实时 GPS 定位成功")

    def _import_nmea(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "导入 NMEA GPS 日志", "", "NMEA logs (*.nmea *.log *.txt);;All files (*.*)"
        )
        if path:
            self.gps_fixes = []
            self.gps_fix_combo.clear()
            self._async(lambda: parse_nmea_file(path), self._show_nmea_report)

    def _show_nmea_report(self, report: dict):
        self.gps_fixes = list(report.get("fixes") or [])
        self.gps_fix_combo.clear()
        for fix in self.gps_fixes:
            label = (
                f"{fix['observed_at']} · {fix['latitude']:.6f}, {fix['longitude']:.6f}"
            )
            self.gps_fix_combo.addItem(label, fix)
        self.gps_status.setText(
            f"导入 {report.get('source_file')} · 有效 RMC fix {len(self.gps_fixes)} · "
            f"拒绝 {report.get('rejected_count', 0)} 行"
        )
        lines = [
            f"NMEA 文件：{report.get('source_file')}",
            f"读取语句：{report.get('lines_read', 0)} · 有效 RMC：{len(self.gps_fixes)} · "
            f"拒绝：{report.get('rejected_count', 0)}",
        ]
        for item in report.get("rejected", [])[:30]:
            lines.append(f"第 {item['line_number']} 行：{item['reason']}")
        self.environment_log.setPlainText("\n".join(lines))
        if self.gps_fixes:
            self.statusBar().showMessage(f"NMEA 导入完成 · {len(self.gps_fixes)} 个有效定位点")

    def _geotag_and_export(self):
        if not self.history_store:
            QMessageBox.warning(
                self, "历史数据库不可用",
                self.history_store_error or "无法初始化本地 SQLite 历史数据库。",
            )
            return
        fix = self.gps_fix_combo.currentData()
        if not fix:
            QMessageBox.information(self, "缺少 GPS 定位", "请先导入有效的 NMEA RMC 日志。")
            return
        if not self.latest_scan_rows and not self.bluetooth_rows:
            QMessageBox.information(
                self, "没有测绘观测",
                "请先完成一次 Wi-Fi 扫描或 BLE 被动扫描。",
            )
            return
        message = (
            f"将 {len(self.latest_scan_rows)} 个 AP 和 {len(self.bluetooth_rows)} 个 BLE 设备"
            "关联到以下 GPS 坐标？\n\n"
            f"{fix['latitude']:.6f}, {fix['longitude']:.6f}\n"
            f"GPS 时间：{fix['observed_at']}（UTC）\n\n"
            "请确认该定位时间与本轮 Wi-Fi / BLE 观测地点和时间相符。"
            "导出的 GeoJSON 会包含 SSID、BSSID 或 BLE 地址等设备信息。"
        )
        answer = QMessageBox.question(
            self, "确认 GPS 位置关联", message,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            session_id = self.history_store.record_geolocated_scan(
                self.latest_scan_rows, fix, self.bluetooth_rows, self.last_history_session
            )
            observations = self.history_store.list_geo_observations(session_id)
            path, _ = QFileDialog.getSaveFileName(
                self, "导出无线环境 GeoJSON", "wireless-survey.geojson", "GeoJSON (*.geojson)"
            )
            if not path:
                self.environment_log.append("GPS 关联已保存到本地历史库；用户取消了 GeoJSON 文件导出。")
                return
            exported = export_geojson(observations, path)
            self.environment_log.append(
                f"已保存测绘会话：{session_id}\n"
                f"GeoJSON：{exported}\n"
                f"地图要素：{len(observations)}（AP + BLE）"
            )
            self.statusBar().showMessage(f"GeoJSON 测绘导出完成 · {len(observations)} 个要素")
        except Exception as exc:
            self._error(f"GPS 关联或 GeoJSON 导出失败：{exc}")

    def _refresh_adapters(self):
        self._async(enumerate_windows_adapters, self._show_adapters)

    def _show_adapters(self, adapters: list[dict]):
        self.adapters = adapters
        self.adapter_table.setRowCount(len(adapters))
        self.adapter_combo.clear()
        wireless = [item for item in adapters if item.get("is_wireless")]
        scan_targets = [item for item in wireless if item.get("is_physical") is True and item.get("is_virtual") is not True]
        for index, adapter in enumerate(adapters):
            if adapter.get("is_wireless") and adapter.get("is_physical") is True:
                kind = "无线物理网卡"
            elif adapter.get("is_wireless") and adapter.get("is_physical") is False:
                kind = "无线虚拟设备"
            elif adapter.get("is_wireless"):
                kind = "无线设备（物理属性未知）"
            elif adapter.get("is_physical") is True:
                kind = "物理网卡"
            elif adapter.get("is_physical") is False:
                kind = "虚拟/其他设备"
            else:
                kind = "其他设备（物理属性未知）"
            values = [
                adapter.get("name") or "(无 Windows 连接名称)",
                adapter.get("description") or adapter.get("pnp_friendly_name") or "",
                adapter.get("status") or adapter.get("pnp_status") or "Unknown",
                adapter.get("mac") or "",
                adapter.get("interface_guid") or "",
                adapter.get("if_index") or "",
                adapter.get("pnp_device_id") or "",
                " / ".join(filter(None, [adapter.get("driver_provider"), adapter.get("driver_version")])),
                f"{kind} · {', '.join(adapter.get('sources', []))}",
            ]
            for column, value in enumerate(values):
                self.adapter_table.setItem(index, column, QTableWidgetItem(str(value)))
        for adapter in scan_targets:
            label = (
                f"{adapter.get('name') or '(未分配接口名)'} | "
                f"{adapter.get('description') or adapter.get('display_name')} | "
                f"{adapter.get('status') or adapter.get('pnp_status') or 'Unknown'}"
            )
            self.adapter_combo.addItem(label, adapter)
        if not wireless:
            self.adapter_combo.addItem("未枚举到无线网卡；请检查设备管理器和驱动", None)
        elif not scan_targets:
            self.adapter_combo.addItem("未发现可确认的物理无线网卡；请检查设备状态", None)
        physical_wireless = sum(1 for item in wireless if item.get("is_physical"))
        self.hardware_summary.setText(
            f"枚举到 {len(adapters)} 个网络设备；无线设备 {len(wireless)} 个；"
            f"确认物理无线网卡 {physical_wireless} 个。设备名称和状态来自 Windows CIM / NetAdapter / PnP。"
        )
        self.statusBar().showMessage(
            f"真实网卡枚举完成 · {len(adapters)} 个网络设备 · {len(wireless)} 个无线设备"
        )

    def _start_wifi_scan(self):
        adapter = self.adapter_combo.currentData()
        if not isinstance(adapter, dict):
            QMessageBox.warning(self, "没有可扫描网卡", "请先刷新并确认 Windows 已枚举到真实无线网卡。")
            return
        backend = self.backend_combo.currentData()
        if backend == "monitor":
            answer = QMessageBox.question(
                self, "确认 Monitor Mode",
                "将对所选真实网卡启用 Npcap Monitor Mode 并进行 2.4 GHz 被动信道扫描。"
                "该操作可能断开该网卡的正常 Wi-Fi 连接；不会发送、注入或干扰数据包。是否继续？",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        elif backend == "auto":
            answer = QMessageBox.question(
                self, "确认自动扫描",
                "程序将根据所选网卡当前真实接口状态选择 Windows WLAN 或 Npcap Monitor 后端。"
                "如果该网卡只能走 Monitor Mode，可能会断开该网卡的正常连接。是否继续？",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        # Clear the visible/current result set before starting work. If the
        # worker fails or times out, a previous scan must not remain visible
        # or be exportable as though it belonged to the new scan.
        self.latest_scan_rows = []
        self.scan_rows = []
        self.table.setRowCount(0)
        self.audit.clear()
        self.bluetooth_rows = []
        self.ble_table.setRowCount(0)
        self.last_history_session = None
        self.scan_log.clear()
        self._async(
            lambda progress: scan_wifi(adapter, backend=backend, progress_callback=progress),
            lambda result, scan_adapter=adapter, scan_backend=backend: self._show_scan(
                result, scan_adapter, scan_backend
            ),
            with_progress=True,
        )

    def _show_scan(self, result, adapter: dict, backend: str):
        rows, raw = result
        self.latest_scan_rows = [dict(row) for row in rows]
        source = rows[0].get("scan_backend") if rows else (backend or "unknown")
        self.last_history_session = None
        history_warning = ""
        if self.history_store:
            try:
                self.last_history_session = self.history_store.record_scan(
                    rows, source=source,
                    adapter_name=str(adapter.get("display_name") or adapter.get("name") or ""),
                    interface_guid=str(adapter.get("interface_guid") or ""),
                )
            except Exception as exc:
                history_warning = f" · 历史库写入失败：{exc}"
        # The discovery table and CSV must show this scan only. The session
        # inventory is retained separately so an empty scan cannot look like
        # a fresh successful scan by leaving old AP rows on screen.
        self.scan_rows = [dict(row) for row in rows]
        session_rows = self.ap_inventory.merge_scan(rows)
        self.table.setRowCount(len(self.scan_rows))
        audit_lines = []
        for index, network in enumerate(self.scan_rows):
            assessment = classify_security(
                network.get("authentication", ""), network.get("encryption", "")
            )
            values = [
                network.get("ssid", ""), network.get("bssid", ""),
                network.get("signal", network.get("signal_dbm", "")),
                network.get("channel", network.get("channel_num", "")),
                network.get("band", ""),
                network.get("beacon_count", ""),
                network.get("probe_response_count", ""),
                network.get("authentication", ""),
                network.get("encryption", ""),
                assessment["level"] if assessment["level"] != "UNKNOWN" else "信息不足",
                network.get("scan_backend", ""),
                network.get("observed_at") or "驱动未提供",
                {"current-scan": "本轮观察", "timestamp-unavailable": "时间戳不可用"}.get(
                    network.get("scan_freshness"), "未知"
                ),
            ]
            for column, value in enumerate(values):
                self.table.setItem(index, column, QTableWidgetItem(str(value)))
            if assessment["level"] != "UNKNOWN":
                audit_lines.append(
                    f"{network.get('ssid')} | {network.get('bssid')} | "
                    f"{assessment['level']} · {assessment['label']}\n{assessment['advice']}"
                )
            else:
                audit_lines.append(
                    f"{network.get('ssid')} | {network.get('bssid')} | 安全信息不足\n"
                    "本轮未取得可验证的认证/加密信息；未将其推断为开放网络。"
                )
        self.audit.setPlainText("\n\n".join(audit_lines) or "本轮没有可供审计的 AP 观测。")
        if hasattr(self, "history_table"):
            self._refresh_history()
        self.statusBar().showMessage(
            f"扫描结束 · {len(rows)} 个本轮 AP · {len(session_rows)} 个会话 AP · "
            f"网卡 {adapter.get('display_name', adapter.get('name', '未知'))}{history_warning}"
        )
        self.scan_log.setPlainText(raw)

    def _export_scan(self):
        if not self.scan_rows:
            QMessageBox.information(self, "没有数据", "请先执行一次真实 Wi-Fi 扫描。")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "导出扫描结果", "wifi-scan.csv", "CSV (*.csv)"
        )
        if not path:
            return
        fields = [
            "ssid", "bssid", "signal", "signal_pct", "signal_dbm", "link_quality_pct", "channel",
            "channel_num", "band", "frequency_mhz", "privacy_enabled", "authentication", "encryption", "radio",
            "security_protocols", "akm_suites", "cipher_suites", "security_ie_present",
            "beacon_count", "probe_response_count", "scan_backend", "observed_at", "scan_freshness",
            "interface_name", "interface_guid", "first_seen", "last_seen", "scan_count",
        ]
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(self.scan_rows)
            self.statusBar().showMessage(f"已导出 {len(self.scan_rows)} 条 AP 记录")
        except OSError as exc:
            self._error(f"导出失败：{exc}")

    def _show_diagnostics(self, report: dict):
        self.last_diagnostic_report = dict(report)
        self.export_diagnostics_button.setEnabled(True)
        lines = [
            f"操作系统：{report.get('os')}",
            f"管理员权限：{report.get('is_admin')}",
            f"TShark：{report.get('tshark') or '未找到'}",
            f"TShark / pcap 运行库：{report.get('tshark_version') or '未读取'}",
            f"Npcap 服务：{report.get('npcap_service') or '未读取'}",
            f"Npcap raw 802.11 Dot11Support：{report.get('npcap_dot11_support') if report.get('npcap_dot11_support') is not None else '未知（无法读取注册表）'}",
            f"Npcap 驱动文件：{', '.join(report.get('npcap_files', [])) or '未检测到'}",
            "",
            "=== Windows 实际网卡 ===",
        ]
        for item in report.get("adapters", []):
            lines.append(
                f"{item.get('display_name')} | {item.get('description')} | "
                f"状态={item.get('status')} | MAC={item.get('mac')} | "
                f"GUID={item.get('interface_guid')} | PnP={item.get('pnp_device_id')} | "
                f"驱动={item.get('driver_provider')} {item.get('driver_version')} | "
                f"无线={item.get('is_wireless')} | 物理={item.get('is_physical')}"
            )
        lines.extend([
            "", "=== Windows WLAN 托管接口原始输出 ===",
            report.get("wlan_interfaces_raw", ""),
            "", "=== Windows WLAN 能力 ===",
            report.get("wireless_capabilities", ""),
            "", "=== TShark 抓包接口 ===",
            report.get("capture_interfaces_raw", ""),
            "", "=== 诊断提示 ===",
            *report.get("notes", []),
        ])
        self.diag.setPlainText("\n".join(lines))
        self.statusBar().showMessage("硬件诊断完成")

    def _export_diagnostics(self):
        report = getattr(self, "last_diagnostic_report", None)
        if not isinstance(report, dict):
            QMessageBox.information(self, "尚无诊断数据", "请先运行一次驱动 / Npcap 诊断。")
            return
        answer = QMessageBox.question(
            self, "导出硬件诊断报告",
            "诊断报告包含网卡名称、MAC 地址、PnP 设备标识、驱动信息和系统环境。请确认你愿意将这些设备信息保存到所选文件。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "保存硬件诊断报告", "wifi-recon-diagnostics.json", "JSON (*.json)"
        )
        if not path:
            return
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "application": "WiFi Recon Toolkit",
            "report": report,
        }
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2, default=str)
                handle.write("\n")
            self.statusBar().showMessage(f"硬件诊断报告已导出：{path}")
        except OSError as exc:
            self._error(f"导出硬件诊断报告失败：{exc}")

    def _show_capture_validation(self, report: dict):
        status = report.get("status", "not-ready")
        labels = {
            "ready": "Monitor Mode 前置条件通过（仍需实际接收帧验证）",
            "runtime-ready": "Npcap runtime 可用，但当前进程不是管理员",
            "not-ready": "Npcap / Monitor Mode 前置检查未通过",
        }
        lines = [
            labels.get(status, status),
            f"管理员权限：{report.get('is_admin')}",
            f"Dot11Support：{report.get('dot11_support')}",
            f"Npcap 服务运行：{report.get('npcap_service_running')}",
            f"TShark：{report.get('tshark')}",
            report.get("tshark_version", ""),
            "", "=== Npcap 接口（按 GUID 映射） ===",
        ]
        for item in report.get("interfaces", []):
            lines.append(
                f"{item.get('id')}. {item.get('name')} · GUID={item.get('interface_guid') or '未知'}"
            )
        lines.extend(["", "=== 未通过项 / 提示 ===", *report.get("notes", [])])
        if report.get("interfaces"):
            self._show_capture_interfaces(report["interfaces"])
        self.capture_interfaces_output.setPlainText("\n".join(lines))
        self.statusBar().showMessage(labels.get(status, status))

    def _show_capture_interfaces(self, interfaces: list[dict]):
        self.capture_interfaces = interfaces
        self.capture_interface_combo.clear()
        self.capture_interface_combo.addItem("请选择真实 Npcap 接口…", None)
        for item in interfaces:
            guid = item.get("interface_guid") or "GUID 未识别"
            label = f"{item['id']}. {item['name']} [{guid}]"
            self.capture_interface_combo.addItem(label, item.get("interface_path"))
        selected = self.adapter_combo.currentData() if hasattr(self, "adapter_combo") else None
        selected_guid = str((selected or {}).get("interface_guid") or "").strip("{}").casefold()
        if selected_guid:
            for index, item in enumerate(interfaces, start=1):
                if item.get("interface_guid") == selected_guid:
                    self.capture_interface_combo.setCurrentIndex(index)
                    break
        self.capture_interfaces_output.setPlainText(
            "\n".join(
                f"{item['id']}. {item['name']} · GUID={item.get('interface_guid') or '未知'}"
                for item in interfaces
            ) or "Npcap 没有返回接口。"
        )

    def _start_passive_capture(self):
        interface_path = self.capture_interface_combo.currentData()
        if not interface_path:
            QMessageBox.information(self, "尚未选择接口", "请先枚举并选择正确的 Npcap 接口。")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "保存被动抓包文件", "wireless-passive-capture.pcapng",
            "PCAPNG (*.pcapng);;PCAP (*.pcap)",
        )
        if not path:
            return
        duration = self.capture_duration.value()
        channel = self.capture_channel_combo.currentData()
        self._async(
            lambda: capture_passive_80211(interface_path, path, duration, channel),
            self._show_passive_capture,
        )

    def _show_passive_capture(self, result):
        self._show_capture_analysis(result)
        self.statusBar().showMessage(
            f"被动抓包完成 · {result.get('management_frame_count', result['frame_count'])} 个管理帧 · "
            f"{result.get('ap_count', len(result.get('networks', [])))} 个 AP"
        )

    def _show_capture_analysis(self, result):
        verdict = evaluate_capture_metadata(result)
        lines = [
            result.get("message", ""),
            f"捕获证据判定：{verdict['status']} · {verdict['detail']}",
            f"802.11 管理帧总数：{result.get('management_frame_count', result.get('frame_count', 0))}",
            f"Beacon / Probe Response：{result.get('frame_count', 0)}",
            f"唯一 AP / BSSID：{result.get('ap_count', len(result.get('networks', [])))}",
            "", "=== 管理帧子类型分布 ===",
            *[
                f"{item.get('name', 'Unknown')} ({item.get('value', '')})：{item.get('count', 0)}"
                for item in result.get("management_subtype_counts", [])
            ],
            "", "=== 信道分布（观察到的 AP / 管理帧，不代表空口占用率） ===",
        ]
        channels = result.get("channel_distribution", [])
        maximum = max((item.get("ap_count", 0) for item in channels), default=1) or 1
        for item in channels:
            bar = "█" * max(1, round(item["ap_count"] / maximum * 20))
            lines.append(
                f"{item.get('band', '未知')} 信道 {item['channel']:>3} {bar} {item['ap_count']} AP · "
                f"Beacon {item['beacon_count']} · Probe Response {item['probe_response_count']}"
            )
        signal = result.get("signal_summary", {})
        average = signal.get("average_dbm")
        if average is None:
            signal_visual = "无可用 Radiotap RSSI 样本；不推测信号强度。"
        else:
            meter = "▰" * max(0, min(20, round((float(average) + 100) / 70 * 20)))
            signal_visual = f"RSSI 相对刻度：{meter} · 平均 {average} dBm（仅用于本次样本比较）"
        lines.extend([
            "", "=== Radiotap RSSI 摘要 ===",
            f"样本数：{signal.get('sample_count', 0)} · 平均：{average if average is not None else '未知'} dBm · "
            f"范围：{signal.get('minimum_dbm') if signal.get('minimum_dbm') is not None else '未知'} 至 "
            f"{signal.get('maximum_dbm') if signal.get('maximum_dbm') is not None else '未知'} dBm",
            signal_visual,
            result.get("interpretation", ""),
            "", "=== AP 明细 ===",
        ])
        for item in result.get("networks", []):
            lines.append(
                f"{item.get('ssid')} | {item.get('bssid')} | 信道 {item.get('channel')} | "
                f"RSSI {item.get('signal_dbm')} dBm | Beacon {item.get('beacon_count')} | "
                f"Probe Response {item.get('probe_response_count')}"
            )
        lines.extend(["", "=== 协议层级 ===", result.get("protocol_summary", "")])
        self.pcap.setPlainText("\n".join(lines))

    def _open_capture(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "选择抓包文件", "",
            "Capture files (*.pcap *.pcapng);;All files (*.*)",
        )
        if path:
            self._async(lambda: analyze_80211_capture(path), self._show_capture_analysis)

    def _async(self, fn, success, with_progress: bool = False):
        if self._busy:
            self.statusBar().showMessage("已有任务正在执行，请稍候…")
            return
        self._busy = True
        self.statusBar().showMessage("正在执行真实硬件 / 扫描任务…")
        thread = QThread(self)
        worker = Worker(fn, with_progress=with_progress)
        worker.moveToThread(thread)
        worker.progress.connect(self._show_progress)
        thread.started.connect(worker.run)
        worker.finished.connect(success)
        worker.finished.connect(thread.quit)
        worker.failed.connect(self._error)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._task_finished)
        thread.start()

    def _show_progress(self, message: str):
        self.statusBar().showMessage(message)
        if hasattr(self, "scan_log"):
            self.scan_log.append(message)

    def _task_finished(self):
        self._busy = False

    def _error(self, message):
        self.statusBar().showMessage("任务失败 · 未生成扫描结果")
        QMessageBox.warning(self, "操作失败", message)
