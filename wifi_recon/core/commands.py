import subprocess
from dataclasses import dataclass

@dataclass
class CommandResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str

def run_command(args: list[str], timeout: int = 25) -> CommandResult:
    # Fixed local commands only; no shell interpolation.
    try:
        p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, shell=False)
        return CommandResult(args, p.returncode, p.stdout, p.stderr)
    except FileNotFoundError as exc:
        return CommandResult(args, 127, "", str(exc))
    except subprocess.TimeoutExpired:
        return CommandResult(args, 124, "", "Command timed out")
