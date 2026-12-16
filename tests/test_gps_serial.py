import sys
import types
import unittest
from unittest.mock import patch

from wifi_recon.services.gps_nmea import list_gps_serial_ports, read_gps_serial


def sentence(body: str) -> bytes:
    checksum = 0
    for char in body:
        checksum ^= ord(char)
    return f"${body}*{checksum:02x}\r\n".encode("ascii")


class FakeSerial:
    payloads = []

    def __init__(self, port, baudrate, timeout):
        self.port = port
        self.baudrate = baudrate
        self.timeout = timeout

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def readline(self):
        if self.payloads:
            return self.payloads.pop(0)
        return b""


class GpsSerialTests(unittest.TestCase):
    def test_reads_until_valid_rmc_and_preserves_serial_source(self):
        FakeSerial.payloads = [
            b"$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,,,A*00\r\n",
            sentence("GPRMC,123519,V,4807.038,N,01131.000,E,0,0,230394,,,A"),
            sentence("GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,,,A"),
        ]
        fake_serial = types.SimpleNamespace(Serial=FakeSerial)
        with patch.dict(sys.modules, {"serial": fake_serial}):
            fix = read_gps_serial("COM7", baudrate=9600, timeout_seconds=3)
        self.assertEqual(fix["serial_port"], "COM7")
        self.assertEqual(fix["baudrate"], 9600)
        self.assertEqual(fix["source"], "live serial NMEA RMC")
        self.assertAlmostEqual(fix["latitude"], 48.1173, places=5)

    def test_enumerates_ports_without_opening_them(self):
        port = types.SimpleNamespace(device="COM7", description="USB GPS Receiver")
        list_ports = types.SimpleNamespace(comports=lambda: [port])
        serial_tools = types.ModuleType("serial.tools")
        serial_tools.list_ports = list_ports
        fake_serial = types.ModuleType("serial")
        fake_serial.__path__ = []
        fake_serial.tools = serial_tools
        with patch.dict(sys.modules, {
            "serial": fake_serial,
            "serial.tools": serial_tools,
            "serial.tools.list_ports": list_ports,
        }):
            self.assertEqual(
                list_gps_serial_ports(),
                [{"device": "COM7", "description": "USB GPS Receiver"}],
            )

    def test_rejects_missing_port_and_unsupported_baudrate(self):
        with self.assertRaisesRegex(ValueError, "串口"):
            read_gps_serial("", timeout_seconds=3)
        with self.assertRaisesRegex(ValueError, "波特率"):
            read_gps_serial("COM3", baudrate=12345, timeout_seconds=3)

    def test_rejects_unbounded_timeout(self):
        with self.assertRaisesRegex(ValueError, "3–180"):
            read_gps_serial("COM3", timeout_seconds=1)


if __name__ == "__main__":
    unittest.main()
