from __future__ import annotations

import base64
import json
import time
from collections.abc import Generator
from pathlib import Path

import pytest
from playwright.sync_api import Browser, Page, Request, sync_playwright

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TOOLKIT_HTML = PROJECT_ROOT / "qa-toolkit.html"
SAMPLE_LOG_PATH = PROJECT_ROOT / "tests" / "fixtures" / "sample_error.log"
SAMPLE_HAR_PATH = PROJECT_ROOT / "tests" / "fixtures" / "sample_network.har"
SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJ1c2VyXzEwMSIsIm5hbWUiOiLmuKzoqabkurrlk6EiLCJyb2xlIjoiYWRtaW4iLCJleHAiOjE3MDAwMDAwMDB9."
    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)


def _make_b64url(payload: dict[str, object]) -> str:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _eval_dict(page: Page, expression: str, arg: object = None) -> dict[str, object]:
    result: object = page.evaluate(expression, arg)
    assert isinstance(result, dict)
    return {str(k): v for k, v in result.items()}


@pytest.fixture(scope="module")
def browser() -> Generator[Browser, None, None]:
    with sync_playwright() as p:
        launched = p.chromium.launch(headless=True)
        yield launched
        launched.close()


@pytest.fixture
def toolkit_page(browser: Browser) -> Generator[tuple[Page, list[str]], None, None]:
    context = browser.new_context()
    page = context.new_page()
    external_requests: list[str] = []

    def _track_request(req: Request) -> None:
        if req.url.startswith(("http://", "https://")):
            external_requests.append(req.url)

    page.on("request", _track_request)
    page.goto(TOOLKIT_HTML.as_uri(), wait_until="load")
    yield page, external_requests
    context.close()


# =============================================================================
# Hidden Edge Case 1: Priority ordering, non-overlapping count, no false positives
# =============================================================================


def test_sanitizer_priority_no_double_count_and_no_false_positives(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page
    raw = (
        f"Authorization: Bearer {SAMPLE_JWT}\n"
        f'{{"token": "{SAMPLE_JWT}", "password": "MyPassword123"}}\n'
        f"https://example.local/cb?token={SAMPLE_JWT}&code=abc123&page=1\n"
        "Bearer sk-secret-token-999\n"
        "CodeRef: userAuthenticationTokenManager v1.2.3.4 build 1.2.3.4.5\n"
        "Host: 192.168.1.25 and 10.0.0.8 and 172.16.4.10\n"
        "User: alice@company.local Phone: 0912-345-678\n"
        "Custom: corp.internal[prod]*? stays masked\n"
    )
    res = _eval_dict(
        page,
        "([text, opts]) => window.QAToolkitCore.Sanitizer.sanitize(text, opts)",
        [raw, {"customKeywords": "corp.internal[prod]*?"}],
    )
    output = res["output"]
    total_count = res["totalCount"]
    breakdown = res["breakdown"]

    assert isinstance(output, str)
    assert isinstance(total_count, int)
    assert isinstance(breakdown, dict)

    # JWT appears 3 times (Auth header, JSON field, URL param) -> counted ONLY as JWT
    assert breakdown["jwt"] == 3
    assert breakdown["authHeader"] == 1  # Only "Bearer sk-secret-token-999"
    assert breakdown["jsonSecret"] == 1  # Only "password": "MyPassword123"
    assert breakdown["urlParam"] == 1  # Only "code=abc123"
    assert breakdown["ipv4"] == 3
    assert breakdown["email"] == 1
    assert breakdown["twPhone"] == 1
    assert breakdown["internalHost"] == 1  # example.local
    assert breakdown["custom"] == 1
    assert total_count == 13

    # Ensure placeholders were not rewritten and benign strings were not false-positived
    assert output.count("[REDACTED_JWT]") == 3
    assert "Authorization: Bearer [REDACTED_JWT]" in output
    assert "Bearer [REDACTED_TOKEN]" in output
    assert '"password": "[REDACTED_SECRET]"' in output
    assert "https://[INTERNAL_HOST]/cb?" in output
    assert "code=[REDACTED_SECRET]" in output
    assert "page=1" in output
    assert "userAuthenticationTokenManager" in output
    assert "v1.2.3.4" in output
    assert "1.2.3.4.5" in output
    assert "[CUSTOM_MASKED]" in output
    assert SAMPLE_JWT not in output
    assert external_requests == []


# =============================================================================
# Hidden Edge Case 2: Large input & ReDoS resilience
# =============================================================================


def test_sanitizer_large_log_redos_performance(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page
    noisy_line = (
        "2026-12-16 INFO payload=" + ("a" * 200) + ' "password":"' + ("x" * 120) + '" '
        "url=https://local.test/api?token=" + ("t" * 100) + " ip=10.1.2.3\n"
    )
    huge_input = noisy_line * 150  # ~70 KB+

    start = time.perf_counter()
    res = _eval_dict(
        page,
        "text => window.QAToolkitCore.Sanitizer.sanitize(text, {})",
        huge_input,
    )
    elapsed = time.perf_counter() - start

    assert elapsed < 2.0
    assert res["totalCount"] == 450
    assert external_requests == []


# =============================================================================
# Hidden Edge Case 3: JSON strict type diff, key-order invariance, malformed JSON
# =============================================================================


def test_json_tool_strict_types_key_order_and_malformed_errors(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page

    # Key order invariance -> 0 diffs
    same_res = _eval_dict(
        page,
        "([a, b]) => window.QAToolkitCore.JsonTool.diffJson(a, b)",
        ['{"b": 2, "a": {"y": true, "x": 1}}', '{"a": {"x": 1, "y": true}, "b": 2}'],
    )
    assert same_res["ok"] is True
    assert same_res["diffs"] == []

    # Strict type diffs + array add/remove
    left = json.dumps(
        {
            "num": 1,
            "flag": True,
            "empty": None,
            "arr": [10, 20],
            "removedKey": "bye",
        }
    )
    right = json.dumps(
        {
            "num": "1",
            "flag": "true",
            "empty": {},
            "arr": [10, 20, 30],
            "addedKey": "hi",
        }
    )
    diff_res = _eval_dict(
        page,
        "([a, b]) => window.QAToolkitCore.JsonTool.diffJson(a, b)",
        [left, right],
    )
    assert diff_res["ok"] is True
    summary = diff_res["summary"]
    assert isinstance(summary, dict)
    assert summary["added"] == 2  # $.addedKey and $.arr[2]
    assert summary["removed"] == 1  # $.removedKey
    assert summary["changed"] == 3  # $.num, $.flag, $.empty

    # Malformed JSON -> graceful error message
    bad_res = _eval_dict(
        page,
        "raw => window.QAToolkitCore.JsonTool.formatJson(raw, { indent: 2 })",
        '{"a": 1, }',
    )
    assert bad_res["ok"] is False
    assert isinstance(bad_res["error"], str)
    assert "JSON 語法錯誤" in bad_res["error"]

    # Sort keys & minify
    sorted_res = _eval_dict(
        page,
        "raw => window.QAToolkitCore.JsonTool.formatJson(raw, { minify: true, sortKeys: true })",
        '{"z": 1, "a": {"d": 4, "b": 2}}',
    )
    assert sorted_res["ok"] is True
    assert sorted_res["result"] == '{"a":{"b":2,"d":4},"z":1}'
    assert external_requests == []


# =============================================================================
# Hidden Edge Case 4: URL duplicate keys/#hash/malformed % & JWT UTF-8/2-part/exp
# =============================================================================


def test_url_and_jwt_edge_cases(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page

    # Duplicate keys, Chinese encoding, #hash preservation
    url_raw = (
        "https://api.example.local/v1/items?tag=first&tag=second"
        "&q=%E6%B8%AC%E8%A9%A6%20QA#section-2"
    )
    parsed = _eval_dict(
        page,
        "u => window.QAToolkitCore.UrlJwtTool.parseUrl(u)",
        url_raw,
    )
    assert parsed["ok"] is True
    assert parsed["baseUrl"] == "https://api.example.local/v1/items"
    assert parsed["hash"] == "#section-2"
    params = parsed["params"]
    assert isinstance(params, list)
    assert params == [
        {"key": "tag", "value": "first"},
        {"key": "tag", "value": "second"},
        {"key": "q", "value": "測試 QA"},
    ]

    # Modify second duplicate key and rebuild
    rebuilt = _eval_dict(
        page,
        "([base, p, h]) => window.QAToolkitCore.UrlJwtTool.buildUrl(base, p, h)",
        [
            parsed["baseUrl"],
            [
                {"key": "tag", "value": "first"},
                {"key": "tag", "value": "updated&special"},
                {"key": "q", "value": "測試 QA"},
            ],
            parsed["hash"],
        ],
    )
    assert rebuilt["ok"] is True
    rebuilt_url = rebuilt["url"]
    assert isinstance(rebuilt_url, str)
    assert "tag=first&tag=updated%26special" in rebuilt_url
    assert rebuilt_url.endswith("#section-2")

    # Malformed percent encoding should not crash
    bad_pct = _eval_dict(
        page,
        "u => window.QAToolkitCore.UrlJwtTool.parseUrl(u)",
        "https://api.example.local/search?bad=%E0%A4%A",
    )
    assert bad_pct["ok"] is True

    # JWT with Chinese + Emoji UTF-8 payload & Base64URL without padding
    header_b64 = _make_b64url({"alg": "HS256", "typ": "JWT"})
    payload_b64 = _make_b64url(
        {"user": "測試人員🧪", "role": "qa_lead", "exp": 1_900_000_000}
    )
    valid_jwt = f"Bearer {header_b64}.{payload_b64}.signaturePart12345"
    jwt_res = _eval_dict(
        page,
        "([tok, nowMs]) => window.QAToolkitCore.UrlJwtTool.inspectToken(tok, nowMs)",
        [valid_jwt, 1_800_000_000_000],
    )
    assert jwt_res["ok"] is True
    assert jwt_res["mode"] == "jwt"
    payload_obj = jwt_res["payload"]
    exp_info = jwt_res["expInfo"]
    assert isinstance(payload_obj, dict)
    assert isinstance(exp_info, dict)
    assert payload_obj["user"] == "測試人員🧪"
    assert exp_info["isExpired"] is False

    # Expired JWT check
    expired_res = _eval_dict(
        page,
        "([tok, nowMs]) => window.QAToolkitCore.UrlJwtTool.inspectToken(tok, nowMs)",
        [valid_jwt, 2_000_000_000_000],
    )
    expired_info = expired_res["expInfo"]
    assert isinstance(expired_info, dict)
    assert expired_info["isExpired"] is True

    # 2-part JWT without signature & without exp -> graceful warning
    two_part = f"{header_b64}.{_make_b64url({'msg': 'no_exp'})}"
    two_part_res = _eval_dict(
        page,
        "tok => window.QAToolkitCore.UrlJwtTool.inspectToken(tok)",
        two_part,
    )
    assert two_part_res["ok"] is True
    assert two_part_res["expInfo"] is None
    assert isinstance(two_part_res["warning"], str)
    assert external_requests == []


# =============================================================================
# Hidden Edge Case 5: Zero external requests, zero storage, XSS safety, clipboard fallback & E2E
# =============================================================================


def test_e2e_zero_network_zero_storage_xss_and_clipboard_fallback(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page

    # Static source check: never reference localStorage/sessionStorage/indexedDB
    html_source = TOOLKIT_HTML.read_text(encoding="utf-8")
    assert "localStorage" not in html_source
    assert "sessionStorage" not in html_source
    assert "indexedDB" not in html_source

    # Tab 1 E2E with fixture sample_error.log + custom keyword
    sample_log = SAMPLE_LOG_PATH.read_text(encoding="utf-8")
    page.fill("#sanitizer-custom-keywords", "acme-corp.internal, GatewayService")
    page.fill("#sanitizer-input", sample_log)
    page.wait_for_timeout(150)

    output_val = page.input_value("#sanitizer-output")
    assert "[REDACTED_JWT]" in output_val
    assert "[REDACTED_TOKEN]" in output_val
    assert "[REDACTED_SECRET]" in output_val
    assert "[INTERNAL_IP]" in output_val
    assert "[MASKED_EMAIL]" in output_val
    assert "[MASKED_PHONE]" in output_val
    assert "[INTERNAL_HOST]" in output_val
    assert "[CUSTOM_MASKED]" in output_val
    assert "userAuthenticationTokenManager" in output_val
    assert "v1.2.3.4" in output_val
    assert "SuperSecret!2026" not in output_val

    count_text = page.text_content("#sanitizer-count-text")
    assert count_text is not None
    assert "本次共遮罩" in count_text
    assert "0 處" not in count_text

    # Simulate file:// clipboard permission rejection -> verify fallback copy works
    page.evaluate(
        """() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: {
                    writeText: () => Promise.reject(new DOMException('Denied', 'NotAllowedError'))
                }
            });
        }"""
    )
    page.click("#btn-sanitizer-copy")
    page.wait_for_timeout(100)
    assert "已複製" in (page.text_content("#btn-sanitizer-copy") or "")

    # Tab 2 E2E: Diff + XSS injection payload
    page.click("#tab-btn-json")
    page.click("#btn-json-mode-diff")
    page.fill("#json-diff-left", '{"html": "<img src=x onerror=window.__xss=1>", "a": 1}')
    page.fill("#json-diff-right", '{"html": "<script>window.__xss=2</script>", "a": "1"}')
    page.click("#btn-json-run-diff")

    diff_text = page.text_content("#json-diff-result") or ""
    assert "[變更] $.a" in diff_text
    assert page.evaluate("() => window.__xss") is None

    # Tab 3 E2E: URL editing + JWT decoding
    page.click("#tab-btn-url-jwt")
    page.fill("#url-raw-input", "https://app.local/test?k=1&k=2#top")
    page.click("#btn-url-add-param")
    key_inputs = page.locator("#url-params-tbody .param-key-input")
    val_inputs = page.locator("#url-params-tbody .param-val-input")
    key_inputs.nth(2).fill("extra")
    val_inputs.nth(2).fill("a b")
    assert page.input_value("#url-built-output") == "https://app.local/test?k=1&k=2&extra=a+b#top"

    page.fill("#jwt-input", SAMPLE_JWT)
    header_text = page.text_content("#jwt-header-output") or ""
    payload_text = page.text_content("#jwt-payload-output") or ""
    meta_text = page.text_content("#jwt-meta") or ""
    assert '"alg": "HS256"' in header_text
    assert '"name": "測試人員"' in payload_text
    assert "已過期" in meta_text

    # Verify zero storage usage and zero external network requests across entire session
    storage_counts = _eval_dict(
        page,
        "() => ({ ls: window.localStorage.length, ss: window.sessionStorage.length })",
    )
    assert storage_counts["ls"] == 0
    assert storage_counts["ss"] == 0
    assert external_requests == []


# =============================================================================
# Phase 2 Hidden Edge Case 1: Tab 1 internal reserved TLD rule & toggle
# =============================================================================


def test_phase2_internal_host_rule_priority_and_toggle(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page
    text = (
        "URL: https://staging.acme-corp.internal/api?code=123\n"
        "Mail: qa.tester@acme-corp.internal\n"
        "Nodes: db.svc.local:5432, ad.office.corp, printer.home.lan\n"
        "CustomEdge: corp.internal[prod]*?\n"
    )
    res_on = _eval_dict(
        page,
        "([t, opts]) => window.QAToolkitCore.Sanitizer.sanitize(t, opts)",
        [text, {"customKeywords": "corp.internal[prod]*?"}],
    )
    bd_on = res_on["breakdown"]
    out_on = res_on["output"]
    assert isinstance(bd_on, dict)
    assert isinstance(out_on, str)
    assert bd_on["email"] == 1
    assert bd_on["internalHost"] == 4
    assert bd_on["custom"] == 1
    assert "staging.acme-corp.internal" not in out_on
    assert "db.svc.local:5432" not in out_on
    assert "ad.office.corp" not in out_on
    assert "printer.home.lan" not in out_on
    assert "[MASKED_EMAIL]" in out_on
    assert "[CUSTOM_MASKED]" in out_on

    # Disable internalHost -> hostnames preserved
    res_off = _eval_dict(
        page,
        "([t, opts]) => window.QAToolkitCore.Sanitizer.sanitize(t, opts)",
        [text, {"internalHost": False}],
    )
    out_off = res_off["output"]
    assert isinstance(out_off, str)
    assert "staging.acme-corp.internal" in out_off
    assert "db.svc.local:5432" in out_off
    assert external_requests == []


# =============================================================================
# Phase 2 Hidden Edge Case 2: Tab 4 HAR malformed/base64/filter & send to Tab 1
# =============================================================================


def test_phase2_har_malformed_base64_filter_and_send_to_tab1_e2e(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page

    # Malformed HAR & missing log.entries
    bad_json = _eval_dict(page, "s => window.QAToolkitCore.HarTool.parseHar(s)", "{invalid")
    assert bad_json["ok"] is False

    missing_entries = _eval_dict(
        page,
        "s => window.QAToolkitCore.HarTool.parseHar(s)",
        '{"log": {}}',
    )
    assert missing_entries["ok"] is False

    # Base64 binary body preview & negative time tolerance
    edge_har = json.dumps(
        {
            "log": {
                "entries": [
                    {
                        "time": -5,
                        "request": {"method": "GET", "url": "https://a.local/img.png"},
                        "response": {
                            "status": 502,
                            "content": {"encoding": "base64", "text": "iVBORw0KGgo="},
                        },
                    }
                ]
            }
        }
    )
    parsed_edge = _eval_dict(page, "s => window.QAToolkitCore.HarTool.parseHar(s)", edge_har)
    assert parsed_edge["ok"] is True
    edge_entries = parsed_edge["entries"]
    assert isinstance(edge_entries, list)
    assert len(edge_entries) == 1
    first_entry = edge_entries[0]
    assert isinstance(first_entry, dict)
    assert first_entry["timeMs"] == 0
    preview_b64 = page.evaluate(
        "([t, enc]) => window.QAToolkitCore.HarTool.formatBodyPreview(t, enc, 100)",
        ["iVBORw0KGgo=", "base64"],
    )
    assert isinstance(preview_b64, str)
    assert "Base64" in preview_b64

    # E2E: upload sample_network.har in Tab 4
    page.click("#tab-btn-har")
    page.set_input_files("#har-file-input", str(SAMPLE_HAR_PATH))
    page.wait_for_selector("#har-list .har-row")
    detail_text = page.text_content("#har-summary-detail") or ""
    assert "總請求: 3" in detail_text
    assert "失敗 (>=400): 1" in detail_text
    assert "慢速 (>=1000ms): 1" in detail_text

    # Default filter (errors OR slow) shows 2 rows (500 error + 1842.4ms slow)
    rows = page.locator("#har-list .har-row")
    assert rows.count() == 2

    # Expand 500 error row and verify primary button sends to Tab 1 and sanitizes
    rows.nth(0).click()
    send_btn = page.locator("#har-list .har-btn-send-tab1").first
    copy_raw_btn = page.locator("#har-list .har-btn-copy-raw").first
    assert "primary" in (send_btn.get_attribute("class") or "")
    assert "warn-subtle" in (copy_raw_btn.get_attribute("class") or "")

    send_btn.click()
    assert page.get_attribute("#tab-btn-sanitizer", "aria-selected") == "true"
    sanitized_out = page.input_value("#sanitizer-output")
    assert "[REDACTED_TOKEN]" in sanitized_out
    assert "[INTERNAL_IP]" in sanitized_out
    assert "[MASKED_EMAIL]" in sanitized_out
    assert "[INTERNAL_HOST]" in sanitized_out
    assert "sk-live-har-secret-99887766" not in sanitized_out
    assert external_requests == []


# =============================================================================
# Phase 2 Hidden Edge Cases 3 & 4: Tab 5 Canvas coords, mosaic, undo & hotkey isolation
# =============================================================================


def test_phase2_redactor_coords_pixelate_undo_reset_and_hotkey_isolation(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page

    # 1. Pure unit tests: High-DPI CSS scaling, reverse drag, tiny click, mosaic average
    scaled = _eval_dict(
        page,
        "() => window.QAToolkitCore.RedactorTool"
        ".clientToCanvasCoords(150, 100, 50, 50, 200, 100, 400, 200)",
    )
    assert scaled["x"] == 200
    assert scaled["y"] == 100

    rev_rect = _eval_dict(
        page,
        "() => window.QAToolkitCore.RedactorTool.normalizeRect(180, 120, 40, 20, 200, 200)",
    )
    assert rev_rect == {"x": 40, "y": 20, "w": 140, "h": 100, "valid": True}

    tiny_rect = _eval_dict(
        page,
        "() => window.QAToolkitCore.RedactorTool.normalizeRect(10, 10, 11, 11, 200, 200)",
    )
    assert tiny_rect["valid"] is False

    # Pixelate 2x2 block: top-left (0,0,0,255), others (200,200,200,255) -> avg 150
    pixelated = page.evaluate(
        """() => {
            const arr = new Uint8ClampedArray([
                0, 0, 0, 255,   200, 200, 200, 255,
                200, 200, 200, 255, 200, 200, 200, 255
            ]);
            window.QAToolkitCore.RedactorTool.pixelateImageData(arr, 2, 2, 2);
            return Array.from(arr);
        }"""
    )
    assert isinstance(pixelated, list)
    assert pixelated[0:4] == [150, 150, 150, 255]
    assert pixelated[12:16] == [150, 150, 150, 255]

    # 2. E2E: load synthetic PNG in Tab 5, draw tools, Undo/Reset, clipboard hint
    page.click("#tab-btn-redactor")
    hint_text = page.text_content("#redactor-file-hint") or ""
    assert "file://" in hint_text
    assert "下載 PNG" in hint_text

    # Generate a 120x80 PNG via offscreen canvas and feed to file input
    png_b64 = page.evaluate(
        """() => {
            const c = document.createElement('canvas');
            c.width = 120;
            c.height = 80;
            const ctx = c.getContext('2d');
            ctx.fillStyle = '#336699';
            ctx.fillRect(0, 0, 120, 80);
            return c.toDataURL('image/png').split(',')[1];
        }"""
    )
    assert isinstance(png_b64, str)
    page.set_input_files(
        "#redactor-file-input",
        {
            "name": "mock.png",
            "mimeType": "image/png",
            "buffer": base64.b64decode(png_b64),
        },
    )
    page.wait_for_selector("#redactor-canvas:not(.hidden)")

    box = page.locator("#redactor-canvas").bounding_box()
    assert box is not None
    # Draw Blackout (reverse drag from bottom-right to top-left)
    page.click("#btn-tool-blackout")
    page.mouse.move(box["x"] + 60, box["y"] + 50)
    page.mouse.down()
    page.mouse.move(box["x"] + 10, box["y"] + 10)
    page.mouse.up()

    # Draw Red Box
    page.click("#btn-tool-redbox")
    page.mouse.move(box["x"] + 70, box["y"] + 15)
    page.mouse.down()
    page.mouse.move(box["x"] + 110, box["y"] + 65)
    page.mouse.up()

    assert page.is_disabled("#btn-redactor-undo") is False

    # Hotkey isolation: switch to Tab 1 and press Ctrl+Z inside textarea -> must NOT undo Tab 5
    page.click("#tab-btn-sanitizer")
    page.click("#sanitizer-input")
    page.keyboard.press("Control+z")
    page.click("#tab-btn-redactor")
    assert page.is_disabled("#btn-redactor-undo") is False

    # Ctrl+Z on Tab 5 undoes 1 op, then Reset clears remaining
    page.click("#redactor-stage")
    page.keyboard.press("Control+z")
    assert "剩餘 1 筆" in (page.text_content("#redactor-status") or "")
    page.click("#btn-redactor-reset")
    assert page.is_disabled("#btn-redactor-undo") is True

    # Simulate file:// clipboard image write denial -> graceful warning
    page.evaluate(
        """() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: {
                    write: () => Promise.reject(new DOMException('Denied', 'NotAllowedError'))
                }
            });
        }"""
    )
    page.click("#btn-redactor-copy")
    page.wait_for_timeout(150)
    status_text = page.text_content("#redactor-status") or ""
    assert "下載 PNG" in status_text
    assert external_requests == []


# =============================================================================
# Phase 2 Hidden Edge Case 5: Tab 6 Jira dynamic steps renumbering, empty fields & XSS
# =============================================================================


def test_phase2_jira_builder_dynamic_steps_empty_fields_and_xss_safety(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page

    # Pure unit test: omit optional empty sections & filter blank steps
    md_minimal = page.evaluate(
        """() => window.QAToolkitCore.JiraTool.buildMarkdown({
            moduleTag: '[API]',
            title: 'Checkout 500',
            severity: 'Critical',
            env: 'Staging',
            browser: 'Chrome',
            os: 'Windows',
            version: 'v2.4.1',
            preconditions: '',
            steps: ['開啟結帳頁', '   ', '點擊送出訂單'],
            expected: '回傳 200',
            actual: '回傳 500',
            logs: ''
        })"""
    )
    assert isinstance(md_minimal, str)
    assert "[API] Checkout 500" in md_minimal
    assert "1. 開啟結帳頁\n2. 點擊送出訂單" in md_minimal
    assert "前置條件" not in md_minimal
    assert "補充 Log" not in md_minimal

    # E2E: add 3 steps, delete step 2 -> renumbered to 1. and 2., XSS safe
    page.click("#tab-btn-jira")
    page.select_option("#jira-module", "[API]")
    page.fill("#jira-title", '<img src=x onerror="window.__xss=9"> 測試標題')
    page.click("#btn-jira-add-step")
    page.click("#btn-jira-add-step")

    step_inputs = page.locator("#jira-steps-container .jira-step-input")
    assert step_inputs.count() == 3
    step_inputs.nth(0).fill("步驟一")
    step_inputs.nth(1).fill("步驟二 - 將刪除")
    step_inputs.nth(2).fill("步驟三")

    # Delete middle step
    page.locator("#jira-steps-container .jira-step-del").nth(1).click()
    nums = page.locator("#jira-steps-container .step-num").all_text_contents()
    assert nums == ["1.", "2."]

    preview = page.input_value("#jira-preview")
    assert "1. 步驟一\n2. 步驟三" in preview
    assert page.evaluate("() => window.__xss") is None
    assert external_requests == []


# =============================================================================
# Phase 3: Theme Toggle, 1280x800 Viewport Density, Sticky, Shortcuts & Samples
# =============================================================================


def test_phase3_theme_toggle_light_mode_variables_and_zero_storage(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page

    # Toggle to light theme explicitly
    initial_theme = page.evaluate("() => document.documentElement.dataset.theme")
    assert initial_theme in ("dark", "light")
    if initial_theme == "dark":
        page.click("#btn-theme-toggle")

    assert page.evaluate("() => document.documentElement.dataset.theme") == "light"
    assert page.text_content("#btn-theme-toggle") == "淺色模式"

    # Verify previously hardcoded dark elements switched to light colors (not #0a0f15/#080c10)
    light_colors = _eval_dict(
        page,
        """() => {
            const outEl = document.getElementById('sanitizer-output');
            const stageEl = document.getElementById('redactor-stage');
            return {
                roBg: getComputedStyle(outEl).backgroundColor,
                stageBg: getComputedStyle(stageEl).backgroundColor,
                bodyBg: getComputedStyle(document.body).backgroundColor
            };
        }""",
    )
    assert light_colors["roBg"] == "rgb(241, 245, 249)"
    assert light_colors["stageBg"] == "rgb(226, 232, 240)"
    assert light_colors["bodyBg"] == "rgb(241, 245, 249)"

    # Toggle back to dark theme
    page.click("#btn-theme-toggle")
    assert page.evaluate("() => document.documentElement.dataset.theme") == "dark"
    assert page.text_content("#btn-theme-toggle") == "深色模式"

    storage_counts = _eval_dict(
        page,
        "() => ({ ls: window.localStorage.length, ss: window.sessionStorage.length })",
    )
    assert storage_counts["ls"] == 0
    assert storage_counts["ss"] == 0
    assert external_requests == []


def test_phase3_viewport_1280x800_density_sticky_and_layout(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page
    page.set_viewport_size({"width": 1280, "height": 800})

    # Verify all 6 tabs have no horizontal overflow at 1280x800
    tab_ids = [
        "#tab-btn-sanitizer",
        "#tab-btn-json",
        "#tab-btn-url-jwt",
        "#tab-btn-har",
        "#tab-btn-redactor",
        "#tab-btn-jira",
    ]
    for tab_id in tab_ids:
        page.click(tab_id)
        overflow = page.evaluate(
            "() => document.documentElement.scrollWidth > document.documentElement.clientWidth"
        )
        assert overflow is False, f"Horizontal overflow detected on {tab_id}"

    # Tab 1: collapsible <details open> + inline copy button visible above the fold
    page.click("#tab-btn-sanitizer")
    assert page.evaluate("() => document.getElementById('sanitizer-rules-details').open") is True
    out_box = page.locator("#sanitizer-output").bounding_box()
    inline_copy_box = page.locator("#btn-sanitizer-copy-inline").bounding_box()
    assert out_box is not None
    assert inline_copy_box is not None
    assert inline_copy_box["y"] < 800
    assert out_box["y"] < 800

    # Collapse and re-expand details
    page.click("#sanitizer-rules-details summary")
    assert page.evaluate("() => document.getElementById('sanitizer-rules-details').open") is False
    page.click("#sanitizer-rules-details summary")
    assert page.evaluate("() => document.getElementById('sanitizer-rules-details').open") is True

    # Tab 3: side-by-side 2-column layout at 1280x800 above the fold
    page.click("#tab-btn-url-jwt")
    url_box = page.locator("#url-raw-input").bounding_box()
    jwt_box = page.locator("#jwt-input").bounding_box()
    assert url_box is not None
    assert jwt_box is not None
    assert jwt_box["x"] > url_box["x"]
    assert url_box["y"] < 800
    assert jwt_box["y"] < 800

    # Tab 6: sticky preview pane + bounded height + non-wrapping delete button
    page.click("#tab-btn-jira")
    jira_styles = _eval_dict(
        page,
        """() => {
            const stickyEl = document.querySelector('.jira-sticky-pane');
            const previewEl = document.getElementById('jira-preview');
            const delBtn = document.querySelector('.jira-step-del');
            return {
                stickyPos: getComputedStyle(stickyEl).position,
                previewHeight: previewEl.getBoundingClientRect().height,
                delWhiteSpace: getComputedStyle(delBtn).whiteSpace
            };
        }""",
    )
    assert jira_styles["stickyPos"] == "sticky"
    preview_h = jira_styles["previewHeight"]
    assert isinstance(preview_h, (int, float))
    assert preview_h <= 625
    assert jira_styles["delWhiteSpace"] == "nowrap"
    assert external_requests == []


def test_phase3_redactor_large_image_fit_shortcuts_and_samples(
    toolkit_page: tuple[Page, list[str]],
) -> None:
    page, external_requests = toolkit_page
    page.set_viewport_size({"width": 1280, "height": 800})

    # 1. Tab 5 large 1600x1200 image stays constrained inside 62vh stage + 1/2/3 shortcuts
    page.click("#tab-btn-redactor")
    large_png_b64 = page.evaluate(
        """() => {
            const c = document.createElement('canvas');
            c.width = 1600;
            c.height = 1200;
            const ctx = c.getContext('2d');
            ctx.fillStyle = '#1e293b';
            ctx.fillRect(0, 0, 1600, 1200);
            return c.toDataURL('image/png').split(',')[1];
        }"""
    )
    assert isinstance(large_png_b64, str)
    page.set_input_files(
        "#redactor-file-input",
        {
            "name": "large.png",
            "mimeType": "image/png",
            "buffer": base64.b64decode(large_png_b64),
        },
    )
    page.wait_for_selector("#redactor-canvas:not(.hidden)")

    stage_box = page.locator("#redactor-stage").bounding_box()
    dl_box = page.locator("#btn-redactor-download").bounding_box()
    assert stage_box is not None
    assert dl_box is not None
    assert stage_box["height"] <= 510  # ~62vh of 800px
    assert dl_box["y"] < 800

    # Keyboard shortcuts 1 / 2 / 3 on Tab 5
    page.click("#redactor-stage")
    page.keyboard.press("2")
    assert "active-tool" in (page.get_attribute("#btn-tool-blackout", "class") or "")
    page.keyboard.press("3")
    assert "active-tool" in (page.get_attribute("#btn-tool-redbox", "class") or "")
    page.keyboard.press("1")
    assert "active-tool" in (page.get_attribute("#btn-tool-mosaic", "class") or "")

    # Typing '2' inside Tab 1 input must NOT switch Tab 5 tool
    page.click("#tab-btn-sanitizer")
    page.fill("#sanitizer-input", "2")
    page.click("#tab-btn-redactor")
    assert "active-tool" in (page.get_attribute("#btn-tool-mosaic", "class") or "")

    # 2. Sample buttons on Tab 1, Tab 2 (format + diff), and Tab 3 (URL + JWT)
    page.click("#tab-btn-sanitizer")
    page.click("#btn-sanitizer-sample")
    assert "[REDACTED_JWT]" in page.input_value("#sanitizer-output")

    page.click("#tab-btn-json")
    page.click("#btn-json-sample")
    assert '"service": "checkout"' in page.input_value("#json-single-output")

    page.click("#btn-json-mode-diff")
    page.click("#btn-json-sample")
    assert "[變更] $.status" in (page.text_content("#json-diff-result") or "")

    page.click("#tab-btn-url-jwt")
    page.click("#btn-url-sample")
    assert "tag=alpha&tag=beta" in page.input_value("#url-built-output")

    page.click("#btn-jwt-sample")
    assert '"name": "測試人員"' in (page.text_content("#jwt-payload-output") or "")
    assert external_requests == []

