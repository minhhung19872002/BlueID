#!/usr/bin/env python3
"""Tenant administration by a platform operator, in a real browser through Caddy (docs/00 D37–D41, docs/06 P12-25).

1. The operator creates a tenant with the wizard (TXT record and invitation shown).
2. The invitation reaches Mailpit; its link sets the first administrator's password; the administrator signs in.
3. The tenant page shows domains, subscriptions (a trial is added), products, history; support signs in as the administrator
   (the administrator gets the mail); the export downloads; the deletion is scheduled and cancelled.
No console errors or CSP violations at 1366 and 375 pixels. Needs dev web + api running and the portal built.
The seeded platform administrator (admin@blue.test) must change its password at first sign-in: this script does it once, to
BID_DEV_OPERATOR_PASSWORD (default below), and signs in with that afterwards (dev only).
Usage: python scripts/dev-tenant-admin-check.py [screenshot-dir]
"""
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import uuid

from playwright.sync_api import sync_playwright

BASE = "https://id.blue.test:54443"
MAILPIT = "http://127.0.0.1:54025"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
OPERATOR = "admin@blue.test"
OPERATOR_PASSWORDS = ["Kestrel-Dev-Pass-2026", os.environ.get("BID_DEV_OPERATOR_PASSWORD", "Harbour-Operator-Dev-2026")]
failed = False


def check(ok, label):
    global failed
    print(("PASS " if ok else "FAIL ") + label)
    failed |= not ok


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"), full_page=True)


def mail_to(address, needle, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        q = urllib.parse.quote(f'to:"{address}"')
        found = json.loads(urllib.request.urlopen(f"{MAILPIT}/api/v1/search?query={q}", timeout=10).read())
        for m in found.get("messages", []):
            body = json.loads(urllib.request.urlopen(f"{MAILPIT}/api/v1/message/{m['ID']}", timeout=10).read())
            text = body.get("Text", "") + " " + body.get("Subject", "")
            if re.search(needle, text):
                return text
        time.sleep(1)
    return None


def sign_in(page, user, passwords):
    for password in passwords:
        page.goto(BASE + "/login?fresh=true")
        page.fill("#UserName", user)
        page.click("#login-next")
        page.fill("#Password", password)
        page.click("#login-submit")
        page.wait_for_load_state("networkidle")
        if "/password/change" in page.url:
            new = passwords[-1]
            page.fill("#NewPassword", new)
            page.fill("#ConfirmPassword", new)
            page.click("button[type=submit]")
            page.wait_for_url("**/portal/**", timeout=20000)
            return True
        if "/portal" in page.url:
            return True
    return False


with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1"])
    ctx = browser.new_context(ignore_https_errors=True, locale="vi-VN", viewport={"width": 1366, "height": 768}, accept_downloads=True)
    page = ctx.new_page()
    problems = []
    page.on("console", lambda m: problems.append(m.text) if m.type == "error" or "Content Security Policy" in m.text else None)
    if not sign_in(page, OPERATOR, OPERATOR_PASSWORDS):
        # The dev operator's password was changed some other time: take the self-service reset path, as a person would.
        started = time.time()
        page.goto(BASE + "/password/forgot")
        page.fill("#UserName", OPERATOR)
        page.click("#forgot-submit")
        link = None
        while link is None and time.time() - started < 60:
            text = mail_to(OPERATOR, "password/reset", timeout=5) or ""
            found = re.findall(r"https://id\.blue\.test:54443/password/reset\?token=[A-Za-z0-9_-]+", text)
            link = found[-1] if found else None
        if link:
            page.goto(link)
            page.fill("#NewPassword", OPERATOR_PASSWORDS[-1])
            page.fill("#ConfirmPassword", OPERATOR_PASSWORDS[-1])
            page.click("button[type=submit]")
            page.wait_for_load_state("networkidle")
    check(sign_in(page, OPERATOR, OPERATOR_PASSWORDS), "the platform operator signs in")
    # The checks read Vietnamese labels: the operator's own language setting decides the portal's.
    page.evaluate("""async () => (await fetch('/me/v1/settings', { method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-BlueID-CSRF': '1' },
        body: JSON.stringify({ locale: 'vi' }) })).status""")

    # 0. A slug the service uses itself is refused with a message that says why (BUG-071; field errors reach the portal).
    page.goto(BASE + "/portal/platform/tenants")
    page.get_by_role("button", name="Tenant mới").click()
    page.fill("#w-name", "Công ty www")
    page.fill("#w-slug", "www")
    page.get_by_role("button", name="Tiếp").click()
    page.fill("#w-domain", "www-reserved.example")
    page.get_by_role("button", name="Tiếp").click()
    page.fill("#w-admin-name", "Quản Trị www")
    page.fill("#w-admin-mail", "owner.www@contact.test")
    page.get_by_role("button", name="Tiếp").click()
    page.get_by_role("button", name="Tạo tenant").click()
    page.wait_for_selector("text=dành cho chính dịch vụ", timeout=15000)
    check(True, "the slug www is refused and the message says it belongs to the service")
    shot(page, "p12-wizard-reserved")
    page.keyboard.press("Escape")
    # The browser logs the refused request (400) itself; that one is expected here.
    problems[:] = [p for p in problems if "status of 400" not in p]

    # 1. The wizard.
    slug = "wiz" + uuid.uuid4().hex[:6]
    contact = f"owner.{slug}@contact.test"
    page.goto(BASE + "/portal/platform/tenants")
    page.get_by_role("button", name="Tenant mới").click()
    page.fill("#w-name", "Công ty " + slug)
    page.fill("#w-slug", slug)
    page.get_by_role("button", name="Tiếp").click()
    page.fill("#w-domain", slug + ".example")
    page.get_by_role("button", name="Tiếp").click()
    page.fill("#w-admin-name", "Quản Trị " + slug)
    page.fill("#w-admin-mail", contact)
    page.get_by_role("button", name="Tiếp").click()
    shot(page, "p12-wizard-confirm")
    page.get_by_role("button", name="Tạo tenant").click()
    page.wait_for_selector("text=blueid-verify=", timeout=15000)
    check(page.locator("text=blueid-verify=").count() > 0, "the wizard shows the TXT record of the primary domain")
    check(page.locator(f"text={contact}").count() > 0, "the wizard says where the invitation went")
    shot(page, "p12-wizard-done")
    page.get_by_role("button", name="Xong").click()

    # 2. The invitation and the first sign-in.
    admin = f"admin@{slug}.blue.test"
    text = mail_to(contact, "password/reset")
    check(text is not None and admin in text, "the invitation reaches the contact address and names the sign-in")
    link = re.search(r"https://id\.blue\.test:54443/password/reset\?token=[A-Za-z0-9_-]+", text or "")
    admin_ctx = browser.new_context(ignore_https_errors=True, locale="vi-VN")
    admin_page = admin_ctx.new_page()
    chosen = "Lantern-Copper-Harbour-41"
    if link:
        admin_page.goto(link.group(0))
        admin_page.fill("#NewPassword", chosen)
        admin_page.fill("#ConfirmPassword", chosen)
        admin_page.click("button[type=submit]")
        admin_page.wait_for_load_state("networkidle")
    check(sign_in(admin_page, admin, [chosen]), "the first administrator chose a password from the mail and signs in")

    # 3. The tenant page.
    page.goto(BASE + "/portal/platform/tenants")
    page.get_by_role("link", name="Công ty " + slug).click()
    page.wait_for_selector("text=Tổng quan", timeout=15000)
    tenant_id = page.url.rstrip("/").split("/")[-1]
    status = page.evaluate("""async ([id, to]) => (await fetch(`/admin/v1/platform/tenants/${id}/subscriptions/sample.standard`, { method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-BlueID-CSRF': '1' }, body: JSON.stringify({ seats: 5, validTo: to, isTrial: true }) })).status""",
                           [tenant_id, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 5 * 86400))])
    check(status == 200, "a five-day trial is added")
    page.reload()
    page.wait_for_selector("text=sắp hết hạn", timeout=15000)
    check(page.locator("text=Dùng thử").count() > 0 and page.locator("text=sắp hết hạn").count() > 0, "the trial shows as a trial that ends soon")
    check(page.locator("text=chờ bản ghi TXT").count() > 0, "the primary domain waits for its TXT record")
    page.wait_for_selector("text=Sản phẩm", timeout=15000)
    shot(page, "p12-tenant-page")

    # Export.
    with page.expect_download() as d:
        page.get_by_role("button", name="Xuất toàn bộ dữ liệu (JSON)").click()
    exported = json.loads(open(d.value.path(), encoding="utf-8").read())
    columns = {k for rows in exported["tables"].values() for row in rows for k in row}
    secret = [c for c in columns if any(w in c for w in ("hash", "secret", "password", "token", "key", "encrypted"))]
    check(admin in json.dumps(exported, ensure_ascii=False) and not secret, f"the export has the people and no secret columns ({secret[:3]})")

    # Deletion scheduled and cancelled.
    page.get_by_role("button", name="Xoá tenant").click()
    page.fill("#del-reason", "Kiểm thử trên dev")
    page.fill("#del-slug", slug)
    page.get_by_role("button", name="Lên lịch xoá").click()
    page.wait_for_selector("text=sẽ bị xoá lúc", timeout=15000)
    check(page.locator("text=sẽ bị xoá lúc").count() > 0, "the deletion banner appears")
    page.get_by_role("button", name="Huỷ việc xoá").click()
    page.wait_for_selector("text=sẽ bị xoá lúc", state="detached", timeout=15000)
    check(True, "the deletion is cancelled")

    # Product-to-product rules (Token Exchange) on the operations page: add one through the form, see it, remove it.
    page.goto(BASE + "/portal/platform/operations")
    page.wait_for_selector("text=Sản phẩm gọi sản phẩm", timeout=15000)
    page.get_by_role("button", name="Thêm luật").click()
    for field, product in (("#rule-from", "BlueDrive"), ("#rule-to", "BlueMail")):
        page.click(field)
        page.keyboard.type(product)
        page.keyboard.press("Enter")
    page.fill("#rule-scopes", "mail.read")
    page.get_by_role("button", name="Lưu").click()
    # The rules table is the only place with a scope tag; the products table above also lists the identifiers.
    page.wait_for_selector("tr:has(.ant-tag:has-text('mail.read'))", timeout=15000)
    check(page.locator("tr:has(.ant-tag:has-text('mail.read'))").count() == 1, "an exchange rule BlueDrive → BlueMail (mail.read) is saved from the form")
    shot(page, "p12-exchange-rules")
    page.locator("tr:has(.ant-tag:has-text('mail.read'))").get_by_role("button", name="Gỡ").click()
    page.get_by_role("button", name="Có").click()
    page.wait_for_selector("tr:has(.ant-tag:has-text('mail.read'))", state="detached", timeout=15000)
    check(True, "and removed")
    page.goto(BASE + "/portal/platform/tenants/" + tenant_id)
    page.wait_for_selector("text=Tổng quan", timeout=15000)

    # The tenant page on a phone: no horizontal scrolling.
    page.set_viewport_size({"width": 375, "height": 812})
    page.reload()
    page.wait_for_selector("text=Tổng quan", timeout=15000)
    check(page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), "the tenant page has no horizontal scroll at 375px")
    shot(page, "p12-tenant-page-375")
    page.set_viewport_size({"width": 1366, "height": 768})
    page.reload()
    page.wait_for_selector("text=Tổng quan", timeout=15000)

    # Support: sign in as the first administrator.
    page.get_by_role("button", name="Đăng nhập hộ (hỗ trợ)").click()
    page.click("#sup-person")
    page.keyboard.type("Quản")
    page.wait_for_selector(f"text={admin}", timeout=15000)
    page.locator(f".ant-select-item-option:has-text('{admin}')").click()
    page.fill("#sup-reason", "Yêu cầu hỗ trợ #1 trên dev")
    shot(page, "p12-support-modal")
    page.get_by_role("button", name="Mở phiên hỗ trợ").click()
    page.wait_for_url(lambda url: url.rstrip("/").endswith("/portal"), timeout=20000)
    me = page.evaluate("async () => { const r = await fetch('/me/v1'); return r.status + ' ' + (await r.text()).slice(0, 300); }")
    check(admin in me, f"the support session acts as the administrator ({page.url} {me[:160]})")
    check(mail_to(admin, "#1 trên dev") is not None, "the tenant's administrator is told about the support session")
    shot(page, "p12-support-session")

    check(not problems, f"no console errors or CSP violations ({problems[:3]})")
    browser.close()

print("TENANT ADMIN CHECK: " + ("FAIL" if failed else "PASS"))
sys.exit(1 if failed else 0)
