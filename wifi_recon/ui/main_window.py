from PySide6.QtCore import QObject, QThread, Signal
from PySide6.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTabWidget, QTableWidget, QTableWidgetItem, QTextEdit, QFileDialog,
    QMessageBox, QHeaderView, QStatusBar, QComboBox, QSpinBox)
import csv
from pathlib import Path
from wifi_recon.services.windows_wifi import scan_wifi, get_interfaces, AccessPointInventory
from wifi_recon.services.diagnostics import collect_diagnostics
from wifi_recon.services.pcap_review import (review_capture, list_capture_interfaces,
    capture_passive_80211)
from wifi_recon.core.audit import classify_security
from wifi_recon.services.history_store import HistoryStore
from wifi_recon.services.bluetooth_inventory import enumerate_bluetooth_devices
from wifi_recon.services.gps_nmea import parse_nmea_text
from wifi_recon.services.geojson_export import dump_geojson
from wifi_recon.services.capture_validation import inspect_capture_stack, evaluate_capture_metadata

class Worker(QObject):
    finished = Signal(object)
    failed = Signal(str)
    def __init__(self, fn):
        super().__init__()
        self.fn = fn
    def run(self):
        try:
            self.finished.emit(self.fn())
        except Exception as exc:
            self.failed.emit(str(exc))

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self._busy = False
        self.scan_rows = []
        self.latest_scan_rows = []
        self.ap_inventory = AccessPointInventory()
        try:
            self.history_store = HistoryStore()
            self.history_store_error = ""
        except Exception as exc:
            self.history_store = None
            self.history_store_error = str(exc)
        self.setWindowTitle("WiFi Recon Toolkit · Windows")
        self.resize(1180, 760)
        self.setStyleSheet("""
            QMainWindow, QWidget { background:#0d1117; color:#e6edf3; }
            QTabWidget::pane { border:1px solid #2b3441; }
            QTabBar::tab { background:#161b22; color:#9aa7b4; padding:11px 18px; }
            QTabBar::tab:selected { color:#4dd0e1; border-bottom:2px solid #4dd0e1; }
            QPushButton { background:#1c2836; border:1px solid #344354; border-radius:6px; padding:9px 14px; color:#e6edf3; }
            QPushButton:hover { border-color:#4dd0e1; }
            QTextEdit, QTableWidget { background:#111820; border:1px solid #2b3441; gridline-color:#2b3441; }
            QHeaderView::section { background:#1c2230; color:#aab7c4; padding:7px; border:0; }
            QLabel#muted { color:#8b98a5; }
        """)
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)
        self._dashboard()
        self._discovery()
        self._audit()
        self._packet()
        self._diagnostics()
        self._history()
        self._environment_map()
        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("就绪 · Windows WLAN API")

    def _dashboard(self):
        w, l = QWidget(), QVBoxLayout()
        w.setLayout(l)
        title = QLabel("WiFi Recon Toolkit")
        title.setStyleSheet("font-size:26px;font-weight:700;color:#4dd0e1")
        l.addWidget(title)
        l.addWidget(QLabel("Windows 原生无线环境发现与防御性安全审计工作站"))
        l.addWidget(QLabel("硬件基线：Atheros AR9271 · 2.4 GHz · 802.11b/g/n"))
        note = QLabel("硬件角色：AR9271 已启用，专用于 Monitor Mode 被动监听；AX200 当前已禁用。下一步验证 Npcap/TShark 是否能从 AR9271 接收原始 802.11 管理帧。")
        note.setWordWrap(True)
        note.setObjectName("muted")
        l.addWidget(note)
        l.addStretch()
        self.tabs.addTab(w, "概览")

    def _discovery(self):
        w, l = QWidget(), QVBoxLayout()
        row = QHBoxLayout()
        scan = QPushButton("扫描附近 Wi-Fi")
        scan.clicked.connect(lambda: self._async(scan_wifi, self._show_scan))
        interfaces = QPushButton("刷新接口状态")
        interfaces.clicked.connect(lambda: self._async(get_interfaces, self.diag.setPlainText))
        export = QPushButton("导出扫描 CSV")
        export.clicked.connect(self._export_scan)
        history = QPushButton("历史记录")
        history.clicked.connect(self._refresh_history)
        row.addWidget(scan); row.addWidget(interfaces); row.addWidget(export); row.addWidget(history); row.addStretch()
        l.addLayout(row)
        self.table = QTableWidget(0, 10)
        self.table.setHorizontalHeaderLabels(["SSID","BSSID","信号","信道","频段","扫描次数","认证","加密","风险","建议"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        l.addWidget(self.table)
        w.setLayout(l)
        self.tabs.addTab(w, "Wi-Fi 发现")

    def _audit(self):
        w, l = QWidget(), QVBoxLayout()
        l.addWidget(QLabel("基于扫描可见的认证/加密字段进行初步分类，不代表完成渗透测试。"))
        self.audit = QTextEdit(); self.audit.setReadOnly(True)
        l.addWidget(self.audit); w.setLayout(l)
        self.tabs.addTab(w, "安全审计")

    def _history(self):
        w, l = QWidget(), QVBoxLayout()
        l.addWidget(QLabel("本地 SQLite 历史库：保存 AP 观测、首次/最近发现时间和防御性审计结果；不保存 Wi-Fi 密码或凭据。"))
        self.history_table = QTableWidget(0, 8)
        self.history_table.setHorizontalHeaderLabels(
            ["SSID", "BSSID", "频段", "信道", "认证", "加密", "首次发现", "扫描次数"])
        self.history_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        l.addWidget(self.history_table)
        audit_history_button = QPushButton("查看历史审计发现")
        audit_history_button.clicked.connect(self._refresh_audit_history)
        l.addWidget(audit_history_button)
        self.history_audit_output = QTextEdit()
        self.history_audit_output.setReadOnly(True)
        self.history_audit_output.setMaximumHeight(180)
        l.addWidget(self.history_audit_output)
        w.setLayout(l)
        self.tabs.addTab(w, "历史数据库")

    def _refresh_history(self):
        if not self.history_store:
            QMessageBox.warning(self, "历史库不可用", self.history_store_error or "无法初始化本地历史数据库。")
            return
        try:
            rows = self.history_store.list_access_points()
            self.history_table.setRowCount(len(rows))
            fields = ["ssid", "bssid", "band", "channel_num", "authentication",
                      "encryption", "first_seen", "scan_count"]
            for i, row in enumerate(rows):
                for j, field in enumerate(fields):
                    self.history_table.setItem(i, j, QTableWidgetItem(str(row.get(field) or "")))
            self.statusBar().showMessage(f"历史数据库 · {len(rows)} 个 AP")
            self.tabs.setCurrentWidget(self.history_table.parentWidget())
        except Exception as exc:
            QMessageBox.warning(self, "读取历史库失败", str(exc))

    def _refresh_audit_history(self):
        if not self.history_store:
            QMessageBox.warning(self, "历史库不可用", self.history_store_error or "无法初始化本地历史数据库。")
            return
        try:
            findings = self.history_store.list_findings()
            lines = [f"历史审计发现：{len(findings)} 条"]
            for item in findings:
                lines.append(
                    f"{item['severity']} | {item.get('bssid') or '未知 BSSID'} | "
                    f"{item['label']} | {item['advice']} | {item['created_at']}")
            self.history_audit_output.setPlainText("\n".join(lines))
        except Exception as exc:
            QMessageBox.warning(self, "读取历史审计失败", str(exc))

    def _environment_map(self):
        w, l = QWidget(), QVBoxLayout()
        controls = QHBoxLayout()
        bluetooth = QPushButton("枚举 Windows 蓝牙设备")
        bluetooth.clicked.connect(lambda: self._async(enumerate_bluetooth_devices, self._show_bluetooth))
        gps_import = QPushButton("导入 GPS NMEA 日志")
        gps_import.clicked.connect(self._import_gps_log)
        mark = QPushButton("将当前 AP 扫描关联到 GPS")
        mark.clicked.connect(self._record_geo_scan)
        export = QPushButton("导出 GeoJSON")
        export.clicked.connect(self._export_geojson)
        controls.addWidget(bluetooth)
        controls.addWidget(gps_import)
        controls.addWidget(mark)
        controls.addWidget(export)
        l.addLayout(controls)
        l.addWidget(QLabel("蓝牙读取 Windows 已枚举设备；GPS 仅解析主动导入的 NMEA 日志。数据保存在本机。"))
        self.environment_output = QTextEdit()
        self.environment_output.setReadOnly(True)
        self.environment_output.setPlaceholderText("蓝牙设备、GPS 定位记录和无线环境测绘结果显示在这里。")
        l.addWidget(self.environment_output)
        w.setLayout(l)
        self.tabs.addTab(w, "无线环境测绘")
        self.bluetooth_rows = []
        self.gps_fixes = []

    def _show_bluetooth(self, devices):
        self.bluetooth_rows = devices
        lines = [f"Windows 已枚举蓝牙设备：{len(devices)} 个"]
        for item in devices:
            lines.append(f"{item['name']} | {item['status']} | ID 尾码：{item['device_id_suffix']}")
        lines.append("说明：这是 Windows PnP 已知/已配对设备清单，不代表主动 BLE 广播扫描结果。")
        self.environment_output.setPlainText("\n".join(lines))

    def _import_gps_log(self):
        path, _ = QFileDialog.getOpenFileName(self, "导入 NMEA GPS 日志", "", "NMEA / Text (*.nmea *.log *.txt);;All files (*.*)")
        if not path:
            return
        try:
            content = Path(path).read_text(encoding="utf-8", errors="replace")
            fixes = parse_nmea_text(content)
            if not fixes:
                QMessageBox.information(self, "未发现有效定位", "文件中没有可用的 RMC 定位记录。请检查 NMEA 格式和定位状态。")
                return
            self.gps_fixes = fixes
            latest = fixes[-1]
            self.environment_output.setPlainText(
                f"GPS 日志导入成功：{len(fixes)} 个有效定位点\n"
                f"最新时间（UTC）：{latest['observed_at']}\n"
                f"纬度：{latest['latitude']}\n经度：{latest['longitude']}\n"
                "点击“将当前 AP 扫描关联到 GPS”可将当前扫描结果与最新定位点建立本地关联。")
        except OSError as exc:
            QMessageBox.warning(self, "读取 GPS 日志失败", str(exc))

    def _record_geo_scan(self):
        if not self.latest_scan_rows:
            QMessageBox.information(self, "没有扫描数据", "请先完成一次包含 AP 结果的 Wi-Fi 扫描。")
            return
        if not self.gps_fixes:
            QMessageBox.information(self, "没有 GPS 数据", "请先导入 GPS NMEA 日志。")
            return
        if not self.history_store:
            QMessageBox.warning(self, "历史库不可用", self.history_store_error or "无法初始化本地历史数据库。")
            return
        fix = self.gps_fixes[-1]
        answer = QMessageBox.question(
            self, "确认位置关联",
            f"将 {len(self.latest_scan_rows)} 条 AP 观测和 {len(self.bluetooth_rows)} 个蓝牙设备关联到以下 GPS 坐标？\n"
            f"{fix['latitude']}, {fix['longitude']}\n时间：{fix['observed_at']}（UTC）\n"
            "请确认该定位时间与扫描时刻相符；位置关联由你手动确认。")
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            session = self.history_store.record_geolocated_scan(self.latest_scan_rows, fix, self.bluetooth_rows, self.last_history_session)
            self.environment_output.append(f"\n已保存测绘记录：{session} · {len(self.latest_scan_rows)} 条 AP 观测")
        except Exception as exc:
            QMessageBox.warning(self, "保存测绘记录失败", str(exc))

    def _export_geojson(self):
        if not self.history_store:
            QMessageBox.warning(self, "历史库不可用", self.history_store_error or "无法初始化本地历史数据库。")
            return
        path, _ = QFileDialog.getSaveFileName(self, "导出无线环境 GeoJSON", "wireless-survey.geojson", "GeoJSON (*.geojson *.json)")
        if not path:
            return
        try:
            observations = self.history_store.list_geo_observations()
            Path(path).write_text(dump_geojson(observations), encoding="utf-8")
            self.statusBar().showMessage(f"已导出 {len(observations)} 条 GeoJSON 测绘记录")
        except Exception as exc:
            QMessageBox.warning(self, "导出 GeoJSON 失败", str(exc))

    def _packet(self):
        w, l = QWidget(), QVBoxLayout()
        controls = QHBoxLayout()
        btn = QPushButton("导入 PCAP / PCAPNG")
        btn.clicked.connect(self._open_capture)
        enum_btn = QPushButton("枚举 Npcap 抓包接口")
        enum_btn.clicked.connect(lambda: self._async(list_capture_interfaces, self._show_capture_interfaces))
        preflight_btn = QPushButton("检查 Npcap/TShark 环境")
        preflight_btn.clicked.connect(lambda: self._async(inspect_capture_stack, self._show_capture_preflight))
        self.capture_interface_combo = QComboBox()
        self.capture_interface_combo.setMinimumWidth(360)
        self.capture_duration = QSpinBox()
        self.capture_duration.setRange(5, 300)
        self.capture_duration.setValue(30)
        self.capture_duration.setSuffix(" 秒")
        self.capture_start_btn = QPushButton("开始被动监听")
        self.capture_start_btn.clicked.connect(self._start_passive_capture)
        controls.addWidget(btn); controls.addWidget(enum_btn); controls.addWidget(preflight_btn); controls.addStretch()
        l.addLayout(controls)
        capture_row = QHBoxLayout()
        capture_row.addWidget(QLabel("监听接口")); capture_row.addWidget(self.capture_interface_combo)
        capture_row.addWidget(QLabel("时长")); capture_row.addWidget(self.capture_duration)
        capture_row.addWidget(self.capture_start_btn)
        l.addLayout(capture_row)
        self.capture_interfaces = QTextEdit(); self.capture_interfaces.setReadOnly(True)
        self.capture_interfaces.setMaximumHeight(110)
        self.capture_interfaces.setPlaceholderText("先枚举接口，核对并选择 AR9271 对应的 Npcap 接口。抓包会请求 Monitor Mode，只采集、不注入、不发送数据包。")
        l.addWidget(self.capture_interfaces)
        self.pcap = QTextEdit(); self.pcap.setReadOnly(True)
        self.pcap.setPlaceholderText("被动监听结果和离线 PCAP/PCAPNG 协议统计将在这里显示。")
        l.addWidget(self.pcap); w.setLayout(l)
        self.tabs.addTab(w, "数据包分析")

    def _diagnostics(self):
        w, l = QWidget(), QVBoxLayout()
        btn = QPushButton("运行硬件与驱动诊断")
        btn.clicked.connect(lambda: self._async(collect_diagnostics, self._show_diagnostics))
        l.addWidget(btn)
        self.diag = QTextEdit(); self.diag.setReadOnly(True)
        l.addWidget(self.diag); w.setLayout(l)
        self.tabs.addTab(w, "硬件诊断")

    def _async(self, fn, success):
        if self._busy:
            self.statusBar().showMessage("已有任务正在执行，请稍候…")
            return
        self._busy = True
        self.statusBar().showMessage("正在执行…")
        thread = QThread(self)
        worker = Worker(fn)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.finished.connect(success)
        worker.finished.connect(thread.quit)
        worker.failed.connect(self._error)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._task_finished)
        thread.start()

    def _task_finished(self):
        self._busy = False

    def _export_scan(self):
        if not self.scan_rows:
            QMessageBox.information(self, "没有数据", "请先执行一次 Wi-Fi 扫描。")
            return
        path, _ = QFileDialog.getSaveFileName(self, "导出扫描结果", "wifi-scan.csv", "CSV (*.csv)")
        if not path:
            return
        fields = ["ssid", "bssid", "signal", "signal_pct", "channel", "channel_num", "band", "authentication", "encryption", "radio", "first_seen", "last_seen", "scan_count"]
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(self.scan_rows)
            self.statusBar().showMessage(f"已导出 {len(self.scan_rows)} 条记录")
        except OSError as exc:
            self._error(f"导出失败：{exc}")

    def _show_scan(self, result):
        current_rows, _raw = result
        current_count = len(current_rows)
        self.latest_scan_rows = [dict(row) for row in current_rows]
        history_warning = ""
        self.last_history_session = None
        if self.history_store:
            try:
                # Persist only this scan's observations. The session inventory
                # also contains older APs that were not necessarily seen again.
                self.last_history_session = self.history_store.record_scan(current_rows)
            except Exception as exc:
                history_warning = f" · 历史库写入失败：{exc}"
        rows = self.ap_inventory.merge_scan(current_rows)
        self.scan_rows = rows
        self.table.setRowCount(len(rows))
        audit_lines = []
        for i, n in enumerate(rows):
            a = classify_security(n.get("authentication", ""), n.get("encryption", ""))
            vals = [n.get("ssid",""), n.get("bssid",""), n.get("signal",""),
                    n.get("channel",""), n.get("band","未知"), n.get("scan_count", 1),
                    n.get("authentication",""), n.get("encryption",""),
                    a["level"], a["advice"]]
            for j, value in enumerate(vals):
                self.table.setItem(i, j, QTableWidgetItem(str(value)))
            audit_lines.append(f'{n.get("ssid","")} | {n.get("bssid","")} | {a["level"]} · {a["label"]}\n  {a["advice"]}')
        self.audit.setPlainText("\n\n".join(audit_lines) or "没有发现可解析的网络。")
        self.statusBar().showMessage(f"扫描完成 · 本次 {current_count} 个 AP · 会话累计 {len(rows)} 个 AP{history_warning}")

    def _show_diagnostics(self, d):
        assessment = d.get("hardware_assessment", {})
        findings = assessment.get("findings", [])
        summary = [f"- {x['device']} | 状态：{x['status']} | Monitor Mode：{x['monitor_mode']} | {x['role']}" for x in findings]
        lines = [f'OS: {d["os"]}', f'TShark: {d["tshark"] or "未找到"}',
                 "Npcap 文件:", *(d["npcap_files"] or ["未检测到常见 Npcap 文件路径"]),
                 "", "=== 自动硬件判定 ===", *(summary or ["未能识别无线网卡"]),
                 f"AR9271 Monitor Mode 用户确认：{'是' if assessment.get('ar9271_monitor_mode_confirmed') else '否/未记录'}",
                 f"AR9271 当前状态：{assessment.get('ar9271_state', 'unknown')}",
                 f"确认备注：{assessment.get('ar9271_confirmation_note', '')}",
                 f"下一步：{assessment.get('next_step', '请人工检查诊断输出。')}",
                 "", "=== 网卡 ===", d["adapters"], "", "=== PnP 网卡设备（含未连接设备）===", d.get("pnp_devices", ""),
                 "", "=== WLAN 能力 ===", d["wireless_capabilities"], "", "=== WLAN 接口 ===", d["interfaces"]]
        self.diag.setPlainText("\n".join(lines))
        self.statusBar().showMessage("硬件诊断完成")

    def _show_capture_preflight(self, report):
        lines = [f"抓包环境状态：{report['status']}",
                 f"TShark：{report.get('tshark') or '未找到'}",
                 f"版本：{report.get('version') or '未知'}"]
        for check in report.get("checks", []):
            lines.append(f"- {check['name']}：{check['status']} · {check['detail']}")
        lines.extend(["", "=== 限制与下一步 ===", *report.get("limitations", [])])
        self.capture_interfaces.setPlainText("\n".join(lines))
        self.statusBar().showMessage(f"Npcap/TShark 预检完成 · {report['status']}")

    def _show_capture_interfaces(self, interfaces):
        self.capture_interface_combo.clear()
        self.capture_interface_combo.addItem("请选择 AR9271 对应接口…", None)
        for item in interfaces:
            self.capture_interface_combo.addItem(f"{item['id']}. {item['name']}", item['id'])
        lines = [f"{item['id']}. {item['name']}" for item in interfaces]
        text = "\n".join(lines)
        ar_matches = [item for item in interfaces if "atheros" in item["name"].lower() or "ar9271" in item["name"].lower()]
        if ar_matches:
            text += "\n\n检测到疑似 AR9271 接口。请核对设备名称后再用于授权网络的被动捕获。"
        else:
            text += "\n\n当前列表未能通过名称识别 AR9271；请结合设备管理器、接口属性和驱动信息人工确认，切勿凭编号猜测。"
        self.capture_interfaces.setPlainText(text)
        self.statusBar().showMessage(f"已枚举 {len(interfaces)} 个抓包接口；请确认所选接口确为 AR9271")

    def _start_passive_capture(self):
        interface_id = self.capture_interface_combo.currentData()
        if interface_id is None:
            QMessageBox.information(self, "尚未选择接口", "请先枚举抓包接口，并选择 AR9271 对应接口。")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "保存被动抓包文件", "ar9271-passive-capture.pcapng",
            "PCAPNG (*.pcapng);;PCAP (*.pcap)")
        if not path:
            return
        duration = self.capture_duration.value()
        self.pcap.setPlainText(
            f"正在使用接口 {interface_id} 请求 Monitor Mode，被动监听 {duration} 秒。\n"
            "如果系统弹出权限提示，请允许；不要关闭程序。")
        self._async(lambda: capture_passive_80211(int(interface_id), path, duration), self._show_passive_capture)

    def _show_passive_capture(self, result):
        verdict = evaluate_capture_metadata(result)
        lines = [f"被动管理帧数量：{result['frame_count']}",
                 f"捕获验证判定：{verdict['status']} · {verdict['detail']}",
                 result.get("message", "")]
        if result.get("networks"):
            lines.extend(["", "发现的无线网络（Beacon / Probe Response）："])
            for item in result["networks"]:
                lines.append(
                    f"SSID: {item['ssid']} | BSSID: {item['bssid']} | 信道: {item['channel']} | "
                    f"信号: {item['signal_dbm']} dBm | Beacon: {item['beacon_count']} | "
                    f"Probe Response: {item['probe_response_count']}"
                )
        radio = result.get("radio_summary", {})
        if radio:
            lines.extend(["", "=== 信道分布（观察到的 AP / 管理帧，不代表空口占用率）==="])
            channel_rows = radio.get("channel_distribution", [])
            max_aps = max((item["ap_count"] for item in channel_rows), default=1) or 1
            for item in channel_rows:
                bar = "█" * max(1, round(item["ap_count"] / max_aps * 20))
                lines.append(
                    f"信道 {item['channel']} {bar} {item['ap_count']} 个 AP · "
                    f"Beacon {item['beacon_count']} · Probe Response {item['probe_response_count']}"
                )
            signal = radio.get("signal_summary", {})
            average = signal.get("average_dbm")
            if average is not None:
                meter = "▰" * max(0, min(20, round((average + 100) / 70 * 20)))
                signal_visual = f"平均 RSSI：{average} dBm {meter}（相对刻度，仅作观测参考）"
            else:
                signal_visual = "无可用 radiotap 信号样本"
            lines.extend(["", "=== 信号强度摘要 ===",
                f"样本数：{signal.get('sample_count', 0)} · "
                f"平均：{average} dBm · "
                f"范围：{signal.get('minimum_dbm')} 至 {signal.get('maximum_dbm')} dBm",
                signal_visual, radio.get("interpretation", "")])
        self.pcap.setPlainText("\n".join(lines))
        self.statusBar().showMessage(f"被动监听完成 · {result['frame_count']} 个管理帧")

    def _open_capture(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择抓包文件", "",
                                              "Capture files (*.pcap *.pcapng);;All files (*.*)")
        if path:
            self._async(lambda: review_capture(path), self.pcap.setPlainText)

    def _error(self, message):
        self.statusBar().showMessage("任务失败")
        QMessageBox.warning(self, "操作失败", message)
