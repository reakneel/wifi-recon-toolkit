import tomllib
import unittest
from pathlib import Path


class ProjectMetadataTests(unittest.TestCase):
    def test_live_gps_runtime_dependency_is_declared_in_project_metadata(self):
        metadata = tomllib.loads(
            (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        )
        dependencies = metadata["project"]["dependencies"]
        self.assertTrue(any(item.lower().startswith("pyserial") for item in dependencies))


if __name__ == "__main__":
    unittest.main()
