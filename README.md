# QA Toolkit — Pure Offline Single-File Debugging Suite

**純離線、零外部依賴、零瀏覽器儲存的 6 合 1 單檔 QA 除錯工具箱**  
A zero-dependency, 100% offline, single-file HTML debugging toolkit built for QA engineers and developers who need to inspect logs, API payloads, tokens, HAR captures, and screenshots without risking data leaks to public web tools.

---

## Key Features / 六大核心工具

Open [`qa-toolkit.html`](./qa-toolkit.html) directly in any modern browser (`file://`) — no installation, no build step, no server required.

| Tab | Tool | Capabilities |
| :--- | :--- | :--- |
| **1** | **Log Sanitizer**<br>資安敏感資訊過濾器 | Priority-ordered, non-overlapping semantic masking (JWT, Bearer/Auth Header, JSON secret keys, URL sensitive query params, IPv4/private IP, Email, Taiwan mobile, internal reserved TLDs `*.internal` / `*.local` / `*.corp` / `*.lan`, and custom keywords) with live match breakdown & one-click copy. |
| **2** | **JSON Formatter & Diff**<br>JSON 格式化與雙欄位比對 | 2-space beautify, minify, recursive key sorting, and strict type-aware structural diff (`200` vs `"200"`, `null` vs `{}`) with color-coded Added / Removed / Changed indicators and syntax error diagnostics. |
| **3** | **URL & JWT Inspector**<br>URL 參數拆解與 JWT 解碼 | Side-by-side `URL` / `URLSearchParams` editor preserving duplicate keys & `#hash` fragments; offline Base64URL + UTF-8 JWT decoder with local `exp` expiration status. |
| **4** | **HAR Error Extractor**<br>HAR 抓錯與慢速分析 | Local `FileReader` parsing for browser `.har` exports; filters failed (`Status >= 400`) and slow (`>= 1000ms` configurable) requests; one-click **Send to Tab 1 Sanitizer** primary action before sharing. |
| **5** | **Screenshot Redactor**<br>截圖打碼與紅框標註 | `Ctrl+V` / `Cmd+V` clipboard paste or file upload onto HTML5 `<canvas>`; Mosaic (pixelate `[1]`), Blackout (`[2]`), and Red Box (`[3]`) tools; non-destructive vector-op Undo (`Ctrl+Z`) & Reset; PNG export. |
| **6** | **Jira Ticket Builder**<br>Jira Bug 單生成器 | Structured form (module, severity, environment/browser/OS/build, dynamic auto-renumbering steps) with sticky live Markdown preview. |

Additional UX highlights: **Light / Dark theme toggle** (memory-only, auto-detects OS preference), compact `1280×800` 100%-zoom viewport layout, and built-in offline sample loaders.

---

## Security & Privacy Principles / 資安設計原則

1. **Single-File HTML (`qa-toolkit.html`)**: All HTML, CSS, and vanilla JavaScript live in one self-contained file.
2. **Zero External Network Requests**: No CDNs, external fonts, analytics, or remote APIs — verified automatically by Playwright network interception (`http://` / `https://` requests = `0`).
3. **Zero Browser Storage**: Strictly forbids `localStorage`, `sessionStorage`, and `IndexedDB`. All pasted logs, HAR files, and screenshots remain in volatile page memory only and vanish when the tab closes.
4. **Strict XSS Prevention**: All dynamic output is rendered strictly via `textContent` and DOM APIs (`.innerHTML =` is banned and statically scanned).

---

## Standard QA Troubleshooting Workflows / 黃金排障 SOP

```text
Workflow A (API Error -> Safe AI / Team Sharing)
  Browser F12 Export .har -> Tab 4 (Filter 4xx/5xx & Slow APIs)
  -> Click "Send to Tab 1 Sanitizer" -> Copy Redacted Output Safely

Workflow B (Visual Bug -> Jira Ticket in 1 Minute)
  Capture Screenshot -> Tab 5 (Ctrl+V -> Mosaic [1] / Red Box [3] -> Download PNG)
  -> Tab 6 (Fill Environment & Auto-Numbered Steps -> Copy Markdown to Jira)
```

For full step-by-step instructions (Traditional Chinese), see [`使用教學.md`](./使用教學.md) or [`使用教學.pdf`](./使用教學.pdf).  
For key engineering issues solved during development, see [`TROUBLESHOOTING.md`](./TROUBLESHOOTING.md).

---

## Four-Gate Automated Verification / 四重自動化硬性門禁

Every change is gated by a single verification entrypoint (`verify.py` / `verify.bat`) and enforced via Git `pre-commit` hook:

1. **Gate 1 — Static Security & Anti-Bypass Scan**: Rejects `# type: ignore`, `# noqa`, `@ts-ignore`, `eslint-disable`, `localStorage`, `sessionStorage`, `indexedDB`, and `.innerHTML =`.
2. **Gate 2 — Ruff Linter**: Strict Python lint rules (`pyproject.toml`).
3. **Gate 3 — Mypy `--strict`**: Full static type checking across `verify.py` and `tests/` with `disallow_any_explicit = true`.
4. **Gate 4 — Pytest + Playwright E2E**: 12 automated unit & headless Chromium tests verifying core pure functions (`window.QAToolkitCore`), zero external network requests, zero storage, XSS safety, and `1280×800` viewport layout.

### Running Verification Locally

```bash
# 1. Create virtual environment & install dev dependencies
python -m venv .venv
.venv\Scripts\pip install pytest playwright ruff mypy
.venv\Scripts\playwright install chromium

# 2. Run all 4 verification gates
python verify.py
# Or on Windows:
verify.bat
```

---

## Project Structure

```text
.
├── qa-toolkit.html          # Main 6-in-1 pure offline single-file HTML toolkit
├── README.md                # Project overview (EN / ZH-TW)
├── TROUBLESHOOTING.md       # Key engineering issues & fixes log
├── 使用教學.md               # Step-by-step user guide (Markdown)
├── 使用教學.pdf              # Printable user guide (PDF)
├── verify.py                # 4-gate automated verification entrypoint
├── verify.bat               # Windows one-click verification runner
├── pyproject.toml           # Strict Ruff, Mypy, and Pytest configuration
├── sanitize_log.py          # Standalone Python CLI log sanitizer
├── AGENTS.md                # Two-phase engineering & quality guardrails
└── tests/
    ├── test_qa_toolkit.py   # Pure-function unit tests & Playwright E2E suite
    └── fixtures/
        ├── sample_error.log # Synthetic error log fixture
        └── sample_network.har # Synthetic HAR capture fixture
```
