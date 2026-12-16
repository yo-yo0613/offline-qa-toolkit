import re
import tkinter as tk
from pathlib import Path

# ==========================================
# 1. 自訂公司與客戶敏感字黑名單（不分大小寫）
#    進公司後把「正在測的客戶品牌名、內部專案代號」直接加進來
# ==========================================
CUSTOM_KEYWORDS = [
    "acme-corp",
    "acme-corp.internal",
    "staging.example.local",
    # "這裡放正在測試的客戶品牌名",
    # "這裡放內部專案代號",
]

# ==========================================
# 2. 自動過濾規則：(名稱, 正則表達式, 替換字樣)
# ==========================================
RULES = [
    # 資料庫連線字串
    ("資料庫連線字串", r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s'\"`<>]+", "[REDACTED_DB_URL]"),
    # Slack / Discord Webhook URL
    ("Webhook URL", r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+", "[REDACTED_WEBHOOK]"),
    # AWS S3 Bucket 路徑
    ("S3 儲存路徑", r"(?i)\bs3://[a-z0-9.\-_]+(?:/[^\s'\"`<>]*)?", "[REDACTED_S3_PATH]"),
    # 內部測試 / Staging 網域
    ("內部測試網域", r"(?i)\bhttps?://[a-z0-9.-]*(?:internal|staging|stg|qa|dev)[a-z0-9.-]*\.[a-z]{2,}(?:/[^\s'\"`<>]*)?", "[REDACTED_INTERNAL_URL]"),
    # Authorization / Bearer Header
    ("Authorization Header", r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s'\"`,;]+", r"\1[REDACTED_TOKEN]"),
    ("Bearer Token", r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1[REDACTED_TOKEN]"),
    # JWT Token
    ("JWT Token", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "[REDACTED_JWT]"),
    # 常見雲端 / AI / GitHub API Key
    ("API Key / 金鑰", r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z\-_]{35}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b", "[REDACTED_API_KEY]"),
    # AdTech 廣告識別碼與活動 ID (IDFA/GAID/AAID/device_id/click_id/campaign_id/creative_id/partner_id)
    ("AdTech 廣告追蹤 / 活動 ID", r"(?i)(['\"]?(?:idfa|gaid|aaid|ifa|device[_-]?id|user[_-]?id|click[_-]?id|bid[_-]?id|session[_-]?id|campaign[_-]?id|creative[_-]?id|partner[_-]?id|slot[_-]?id|advertiser[_-]?id)['\"]?\s*[:=]\s*['\"]?)([^'\"\s,&;}{]+)(['\"]?)", r"\1[REDACTED_AD_ID]\3"),
    # 泛用密碼 / Secret / Token / Cookie 欄位
    ("密碼 / Secret / Token / Cookie", r"(?i)(['\"]?(?:api[_-]?key|secret|token|password|passwd|access[_-]?key|client[_-]?secret|private[_-]?key|set-cookie|cookie)['\"]?\s*[:=]\s*['\"]?)([^'\"\s,;}{]+)(['\"]?)", r"\1[REDACTED_SECRET]\3"),
    # Email（含公司內部信箱）
    ("Email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]"),
    # 台灣手機號碼
    ("台灣手機號碼", r"\b09\d{2}[-\s]?\d{3}[-\s]?\d{3}\b", "[REDACTED_PHONE]"),
    # 台灣身分證字號
    ("台灣身分證字號", r"\b[A-Z][1289]\d{8}\b", "[REDACTED_TW_ID]"),
    # IPv4 位址（排除 127.0.0.1 / 0.0.0.0）
    ("IP 位址", r"\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED_IP]"),
    # 本機使用者路徑
    ("本機使用者路徑 (Windows)", r"(?i)([A-Z]:\\Users\\)[^\\/\s]+", r"\1[USER]"),
    ("本機使用者路徑 (Mac/Linux)", r"(/Users/|/home/)[^/\s]+", r"\1[USER]"),
]


def sanitize_text(text: str) -> tuple[str, dict[str, int]]:
    stats: dict[str, int] = {}
    result = text

    for label, pattern, replacement in RULES:
        result, count = re.subn(pattern, replacement, result)
        if count > 0:
            stats[label] = stats.get(label, 0) + count

    for kw in CUSTOM_KEYWORDS:
        if kw.strip():
            result, count = re.subn(re.escape(kw.strip()), "[REDACTED_COMPANY]", result, flags=re.IGNORECASE)
            if count > 0:
                stats["自訂公司／客戶關鍵字"] = stats.get("自訂公司／客戶關鍵字", 0) + count

    return result, stats


def print_report(stats: dict[str, int]):
    total = sum(stats.values())
    print("\n" + "=" * 48)
    print(f"🛡️  過濾明細報告（共遮蔽 {total} 處敏感資訊）")
    print("=" * 48)
    if not stats:
        print("  （未偵測到敏感資訊）")
    else:
        for label, cnt in stats.items():
            print(f"  • {label}：{cnt} 處")
    print("=" * 48)


def copy_to_clipboard(text: str):
    root = tk.Tk()
    root.withdraw()
    root.clipboard_clear()
    root.clipboard_append(text)
    root.update()
    root.destroy()


def mode_clipboard():
    root = tk.Tk()
    root.withdraw()
    try:
        raw = root.clipboard_get()
    except tk.TclError:
        print("❌ 剪貼簿裡目前沒有文字！")
        root.destroy()
        return
    root.destroy()

    cleaned, stats = sanitize_text(raw)
    copy_to_clipboard(cleaned)
    print_report(stats)
    print("✅ 已自動寫回剪貼簿！直接去 AI 視窗按 Ctrl + V 即可。\n")


def mode_cmd_paste():
    print("\n請直接貼上多段 Error Log / Token / 廣告封包。")
    print("👉 貼完後，請換行輸入 END 再按 Enter 開始過濾：\n")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "END":
            break
        lines.append(line)

    raw = "\n".join(lines)
    cleaned, stats = sanitize_text(raw)
    copy_to_clipboard(cleaned)

    print_report(stats)
    print("\n📄 【去識別化後的安全版】\n")
    print(cleaned)
    print("\n✅ 安全版已同時自動複製到剪貼簿，可以直接 Ctrl + V 貼上！\n")


def mode_file():
    path_str = input("\n請貼上 Log 檔案路徑（可直接含雙引號）：").strip().strip('"').strip("'")
    p = Path(path_str)
    if not p.exists():
        print(f"❌ 找不到檔案：{p}\n")
        return
    raw = p.read_text(encoding="utf-8", errors="ignore")
    cleaned, stats = sanitize_text(raw)
    out_path = p.with_name(f"{p.stem}_safe{p.suffix}")
    out_path.write_text(cleaned, encoding="utf-8")

    print_report(stats)
    print(f"✅ 安全版已存檔至：{out_path}\n")


def main():
    while True:
        print("=== 🛡️  Error Log / Token / AdTech 離線去識別化工具 ===")
        print("1. 剪貼簿一鍵過濾（Ctrl+C 後直接洗回剪貼簿）")
        print("2. CMD 貼上多段 Log 過濾（顯示明細＋結果）")
        print("3. 讀取整個 Log 檔案並輸出安全版")
        print("0. 離開")
        choice = input("\n請選擇模式 (1/2/3/0)：").strip()

        if choice == "1":
            mode_clipboard()
        elif choice == "2":
            mode_cmd_paste()
        elif choice == "3":
            mode_file()
        elif choice == "0":
            print("Bye!")
            break
        else:
            print("⚠️ 請輸入 1、2、3 或 0。\n")


if __name__ == "__main__":
    main()