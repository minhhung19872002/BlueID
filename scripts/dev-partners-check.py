"""Real-browser check of partner relationships (docs/00 D170) against BlueID dev: python scripts/dev-partners-check.py [shot-dir]

acme.test (partner) invites, bluemail.test (customer) accepts fewer roles, a person of the partner enters, works, goes home, the customer ends it.
The second factor is written into the two dev sessions (dev database only). The relationship is ended at the end; its rows stay as history.
Layout: no page wider than the window at 375 and 1366.
"""
import json
import os
import subprocess
import sys

from playwright.sync_api import expect, sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://id.blue.test:54443"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
PARTNER, CUSTOMER = "admin@acme.test", "admin@bluemail.test"
# The sample administrators use different languages: acme Vietnamese, bluemail English.
WORDS = {who: json.load(open(os.path.join(ROOT, "web", "src", "i18n", "locales", lang + ".json"), encoding="utf-8")) for who, lang in ((PARTNER, "vi"), (CUSTOMER, "en"))}


def word(who, key):
    group, name = key.split(".")
    return WORDS[who][group][name]


if SHOTS:
    os.makedirs(SHOTS, exist_ok=True)


def env(name):
    for line in open(os.path.join(ROOT, "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    sys.exit(f"{name} is not in deploy/.env.dev")


def second_factor(upn):
    sql = ("update auth.sessions s set amr = '[\"pwd\",\"otp\",\"mfa\"]' from directory.users u where u.id = s.user_id and s.revoked_at is null "
           f"and s.created_at > now() - interval '10 minutes' and u.user_principal_name = '{upn}'")
    subprocess.run(["docker", "exec", "blueid-dev-postgres-1", "psql", "-U", "blueid", "-d", "blueid", "-qc", sql], check=True)


def sign_in(page, user):
    page.goto(BASE + "/login?fresh=true&ui_locales=en")
    page.fill("#UserName", user)
    page.click("#login-next")
    page.fill("#Password", env("BID_SEED_USER_PASSWORD"))
    page.click("#login-submit")
    page.wait_for_url("**/portal/**", timeout=30000)
    second_factor(user)


def look(page, name):
    for width, height in ((375, 812), (1366, 768)):
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_timeout(400)
        wide = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        assert wide <= 0, f"{name} is {wide} px too wide at {width}"
        if SHOTS:
            page.screenshot(path=os.path.join(SHOTS, f"{name}-{width}.png"), full_page=True)


with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP *.blue.test 127.0.0.1"])
    problems = []

    def new_page():
        page = browser.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 768}, locale="en-GB").new_page()
        page.on("pageerror", lambda e: problems.append(f"{page.url}: {e}"))
        page.on("console", lambda m: problems.append(f"{page.url}: {m.text}") if "Content Security Policy" in m.text else None)
        return page

    partner, customer = new_page(), new_page()
    sign_in(partner, PARTNER)
    sign_in(customer, CUSTOMER)

    partner.goto(BASE + "/portal/admin/partners")
    partner.get_by_role("tab", name=word(PARTNER, "partners.customers")).click()
    partner.get_by_role("button", name=word(PARTNER, "partners.invite")).click()
    dialog = partner.get_by_role("dialog")
    dialog.get_by_label(word(PARTNER, "partners.name")).fill("Browser check")
    for role in ("USER_ADMIN", "AUDIT_READER"):
        dialog.get_by_label(word(PARTNER, "partners.roles")).click()
        dialog.get_by_label(word(PARTNER, "partners.roles")).fill(word(PARTNER, "role." + role))
        partner.keyboard.press("Enter")
    dialog.get_by_text(word(PARTNER, "partners.invite")).first.click()
    look(partner, "invite")
    dialog.get_by_role("button", name=word(PARTNER, "partners.create_invitation")).click()
    code = dialog.locator("code").inner_text().strip()
    assert len(code) == 43, code
    look(partner, "code")
    dialog.get_by_role("button", name=word(PARTNER, "partners.code_kept")).click()
    print("ok invitation made, code shown once")

    customer.goto(BASE + "/portal/admin/partners")
    customer.get_by_role("button", name=word(CUSTOMER, "partners.use_invitation")).click()
    dialog = customer.get_by_role("dialog")
    dialog.get_by_label(word(CUSTOMER, "partners.code")).fill(code)
    dialog.get_by_role("button", name=word(CUSTOMER, "partners.look")).click()
    dialog.get_by_text(word(CUSTOMER, "partners.domain"), exact=True).wait_for()
    # Not uncheck(): it reads the state before React has drawn the click.
    dialog.get_by_role("checkbox").nth(0).click()
    expect(dialog.get_by_role("checkbox").nth(0)).not_to_be_checked()
    look(customer, "accept")
    dialog.get_by_role("button", name=word(CUSTOMER, "partners.accept")).click()
    dialog.wait_for(state="hidden")
    row = customer.locator("tr", has_text="Browser check").filter(has_text=word(CUSTOMER, "partners.status_ACTIVE")).first
    row.wait_for()
    look(customer, "partners")
    end = row.get_by_role("button", name=word(CUSTOMER, "partners.end"), exact=True).bounding_box()
    card = customer.locator(".ant-table-content").first.bounding_box()
    assert end["x"] + end["width"] <= card["x"] + card["width"], "the End button is out of sight at 1366"
    print("ok accepted with fewer roles")

    partner.reload()
    partner.get_by_role("tab", name=word(PARTNER, "partners.customers")).click()
    mine = partner.locator("tr", has_text="Browser check").filter(has_text=word(PARTNER, "partners.status_ACTIVE")).first
    mine.get_by_role("button", name=word(PARTNER, "partners.choose_people")).click()
    dialog = partner.get_by_role("dialog")
    dialog.get_by_role("combobox", name=word(PARTNER, "partners.add_person"), exact=True).fill("admin@acme")
    partner.locator(".ant-select-item-option", has_text=PARTNER).first.click()
    look(partner, "people")
    dialog.get_by_role("button", name=word(PARTNER, "common.save")).click()
    dialog.wait_for(state="hidden")
    mine.get_by_role("link", name=word(PARTNER, "partners.enter")).click()
    partner.wait_for_url("**/portal/")
    back = partner.get_by_role("link", name=word(PARTNER, "partners.leave"))
    back.wait_for()
    partner.goto(BASE + "/portal/admin/users")
    partner.locator("tr", has_text="@bluemail.test").first.wait_for()
    look(partner, "inside")
    print("ok the partner's person sees the customer's people")

    back.click()
    partner.wait_for_url("**/portal/admin/partners")
    partner.get_by_text(word(PARTNER, "partners.customers")).first.wait_for()
    assert partner.get_by_role("link", name=word(PARTNER, "partners.leave")).count() == 0
    print("ok back at home")

    # All of them: a run that stopped half-way left its own behind.
    active = customer.locator("tr", has_text="Browser check").filter(has_text=word(CUSTOMER, "partners.status_ACTIVE"))
    while (left := active.count()) > 0:
        active.first.get_by_role("button", name=word(CUSTOMER, "partners.end"), exact=True).click()
        customer.locator(".ant-popover:visible").get_by_role("button", name=word(CUSTOMER, "partners.end"), exact=True).click()
        expect(active).to_have_count(left - 1)
    look(customer, "ended")
    print("ok ended by the customer")
    # Invitations of runs that stopped half-way.
    partner.reload()
    partner.get_by_role("tab", name=word(PARTNER, "partners.customers")).click()
    partner.locator("tr", has_text="Browser check").first.wait_for()
    partner.wait_for_timeout(1000)
    waiting = partner.locator("tr", has_text="Browser check").get_by_role("button", name=word(PARTNER, "partners.withdraw"), exact=True)
    while (left := waiting.count()) > 0:
        waiting.first.click()
        partner.locator(".ant-popover:visible").get_by_role("button", name=word(PARTNER, "partners.withdraw"), exact=True).click()
        expect(waiting).to_have_count(left - 1)
    browser.close()
    if problems:
        sys.exit("\n".join(problems))
print("PARTNERS OK")
