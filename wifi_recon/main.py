import sys
from PySide6.QtWidgets import QApplication
from wifi_recon.ui.main_window import MainWindow

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("WiFi Recon Toolkit")
    app.setOrganizationName("WiFi Recon Toolkit")
    window = MainWindow()
    window.show()
    return app.exec()

if __name__ == "__main__":
    raise SystemExit(main())
