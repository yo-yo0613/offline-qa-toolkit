from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

FORBIDDEN_BYPASS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("type: ignore", re.compile(r"#\s*type:\s*ignore\b", re.IGNORECASE)),
    ("noqa", re.compile(r"#\s*noqa\b", re.IGNORECASE)),
    ("@ts-ignore", re.compile(r"@ts-ignore\b", re.IGNORECASE)),
    ("@ts-expect-error", re.compile(r"@ts-expect-error\b", re.IGNORECASE)),
    ("eslint-disable", re.compile(r"eslint-disable\b", re.IGNORECASE)),
]

FORBIDDEN_HTML_APIS: list[tuple[str, re.Pattern[str]]] = [
    ("localStorage", re.compile(r"\blocalStorage\b")),
    ("sessionStorage", re.compile(r"\bsessionStorage\b")),
    ("indexedDB", re.compile(r"\bindexedDB\b")),
    ("innerHTML", re.compile(r"\.innerHTML\s*=")),
]


def resolve_python_executable() -> str:
    candidates = [
        ROOT / ".venv" / "Scripts" / "python.exe",
        ROOT / ".venv" / "bin" / "python",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def scan_forbidden_patterns() -> list[str]:
    violations: list[str] = []

    py_files = [
        p
        for p in ROOT.rglob("*.py")
        if p.name != "verify.py" and ".venv" not in p.parts and "__pycache__" not in p.parts
    ]
    for path in py_files:
        content = path.read_text(encoding="utf-8")
        for idx, line in enumerate(content.splitlines(), start=1):
            for label, pattern in FORBIDDEN_BYPASS_PATTERNS:
                if pattern.search(line):
                    rel = path.relative_to(ROOT)
                    violations.append(f"[禁止繞過規則] {rel}:{idx} 發現 '{label}'")

    html_file = ROOT / "qa-toolkit.html"
    if html_file.exists():
        html_content = html_file.read_text(encoding="utf-8")
        for idx, line in enumerate(html_content.splitlines(), start=1):
            for label, pattern in FORBIDDEN_BYPASS_PATTERNS:
                if pattern.search(line):
                    violations.append(f"[禁止繞過規則] qa-toolkit.html:{idx} 發現 '{label}'")
            for label, pattern in FORBIDDEN_HTML_APIS:
                if pattern.search(line):
                    violations.append(f"[資安護欄違規] qa-toolkit.html:{idx} 禁用 '{label}'")

    return violations


def run_step(title: str, cmd: list[str]) -> bool:
    print(f"\n=== {title} ===")
    print(f"$ {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=ROOT, check=False)
    if result.returncode != 0:
        print(f"[FAIL] {title} 未通過 (Exit Code: {result.returncode})")
        return False
    print(f"[PASS] {title} 通過")
    return True


def main() -> int:
    python_exe = resolve_python_executable()
    print(f"[INFO] 使用 Python 執行檔: {python_exe}")

    print("\n=== [1/4] 靜態防作弊與資安護欄掃描 ===")
    violations = scan_forbidden_patterns()
    if violations:
        for item in violations:
            print(f"[FAIL] {item}")
        return 1
    print("[PASS] 零繞過註解、零 Storage/危險 DOM 寫入")

    steps: list[tuple[str, list[str]]] = [
        ("[2/4] Ruff Linter 檢查", [python_exe, "-m", "ruff", "check", "."]),
        (
            "[3/4] Mypy 嚴格型別檢查",
            [python_exe, "-m", "mypy", "--strict", "verify.py", "tests"],
        ),
        ("[4/4] Pytest 單元與 Playwright E2E 測試", [python_exe, "-m", "pytest", "-v"]),
    ]

    for title, cmd in steps:
        if not run_step(title, cmd):
            return 1

    print("\n==========================================")
    print("[ALL GREEN] 全部 4 道硬性驗收全數通過!")
    print("==========================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
