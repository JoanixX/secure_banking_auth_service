"""Run from the Rust fixture against an isolated loopback account."""
import base64
import hmac
import os
import time

from playwright.sync_api import expect, sync_playwright


def codes(seed):
    """Use a fresh real TOTP time step for each protected change."""
    previous = -1
    while True:
        now = int(time.time() // 30)
        if now <= previous:
            time.sleep(max(0, (previous + 1) * 30 - time.time() + 0.1))
            continue
        previous = now
        tag = hmac.digest(base64.b32decode(seed), now.to_bytes(8, "big"), "sha1")
        offset = tag[-1] & 15
        value = int.from_bytes(tag[offset:offset + 4], "big") & 0x7fffffff
        yield f"{value % 1000000:06d}"


def exercise_revocation(browser, page, root, password):
    target = os.environ["PORTAL_TEST_TARGET"]
    victim = browser.new_page()
    victim.goto(root + "/account")
    victim.fill("#email", target)
    victim.fill("#password", password)
    victim.click("#login .primary")
    expect(victim.locator("#identity")).to_have_text(target)
    rows = page.locator("#users li").filter(has_text=target)
    while not rows.count() and page.locator("#next").is_enabled():
        previous = page.locator("#page").inner_text()
        page.click("#next")
        expect(page.locator("#page")).not_to_have_text(previous)
    button = rows.get_by_role("button", name="Revoke sessions")
    button.click()
    expect(page.locator("#detail")).to_contain_text(target)
    page.click("#cancel")
    victim.reload()
    expect(victim.locator("#identity")).to_have_text(target)
    button.click()
    with page.expect_response("**/revoke-sessions") as done:
        page.click("#confirm")
    assert done.value.status == 204, done.value.status
    expect(page.locator("#notice")).to_contain_text("Sessions revoked for " + target)
    victim.reload()
    expect(victim.locator("#login")).to_be_visible()
    # A replay must not revoke a later, legitimate login.
    victim.fill("#email", target)
    victim.fill("#password", password)
    victim.click("#login .primary")
    expect(victim.locator("#identity")).to_have_text(target)
    request = done.value.request
    replay = page.request.post(request.url, headers={
        "Origin": root, "X-BFF": "1",
        "X-CSRF-Token": request.header_value("x-csrf-token"),
    }, data=request.post_data_json)
    assert replay.status == 401
    victim.reload()
    expect(victim.locator("#identity")).to_have_text(target)
    victim.close()


def exercise(browser):
    page = browser.new_page(viewport={"width": 360, "height": 820})
    page.set_default_timeout(8000)
    client = page.context.new_cdp_session(page)
    client.send("WebAuthn.enable")
    client.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2",
        "transport": "internal",
        "hasResidentKey": True,
        "hasUserVerification": True,
        "isUserVerified": True,
        "automaticPresenceSimulation": True,
    }})
    root = os.environ["PORTAL_TEST_ORIGIN"]
    password = os.environ["PORTAL_TEST_PASSWORD"]
    seed = os.environ.get("PORTAL_TEST_SEED")
    factor = codes(seed)
    page.goto(root + "/account")
    page.fill("#email", os.environ["PORTAL_TEST_EMAIL"])
    page.fill("#password", password)
    if seed:
        page.fill("#totp", next(factor))
    page.click("#login .primary")
    page.click("#add-key")
    page.fill("#key-name", "Work laptop")
    page.fill("#key-password", password)
    if seed:
        spent = next(factor)
        page.fill("#key-code", spent)
    assert page.evaluate("document.body.scrollWidth <= innerWidth")
    with page.expect_response("**/passkeys/register/finish") as result:
        page.click("#key-confirm")
    assert result.value.status == 201, result.value.status
    assert set(result.value.json()) == {"id", "label", "created_at"}
    expect(page.locator("#key-list strong")).to_have_text("Work laptop")
    assert page.evaluate("!localStorage.length && !sessionStorage.length")
    # A duplicate delivery of the completed registration cannot create a key.
    duplicate = page.request.post(
        result.value.url, headers={
            "Origin": root, "X-BFF": "1",
            "X-CSRF-Token": result.value.request.headers["x-csrf-token"],
        }, data=result.value.request.post_data_json,
    )
    assert duplicate.status == 400
    # Keep the original password family alive while the device opens
    # a second session without an email address or password.
    original = page.context.cookies()
    page.context.clear_cookies()
    page.reload()
    if seed:
        for code, expected in [("", "mfa_required"), (spent, "invalid_credentials")]:
            page.fill("#totp", code)
            with page.expect_response("**/passkeys/login/finish") as denied:
                page.click("#passkey-login")
            assert denied.value.status == 401
            assert denied.value.json()["error"] == expected
            assert all(c["name"] != "__Host-bank-session" for c in page.context.cookies())
        page.fill("#totp", next(factor))
    with page.expect_response("**/passkeys/login/finish") as login:
        page.click("#passkey-login")
    assert login.value.status == 204, login.value.status
    expect(page.locator("#identity")).to_have_text(os.environ["PORTAL_TEST_EMAIL"])
    expect(page.locator("#devices li")).to_have_count(2)
    session = page.context.cookies()
    assert len(session) == 1 and session[0]["name"] == "__Host-bank-session"
    assert session[0]["httpOnly"] and session[0]["secure"]
    assert session[0]["value"] != original[0]["value"]
    if seed:
        expect(page.locator("#admin")).to_be_visible()
        exercise_revocation(browser, page, root, password)
        page.click("#logout")
        expect(page.locator("#login")).to_be_visible()
        return
    assert set(login.value.request.post_data_json) == {"transaction", "credential"}
    repeated = page.request.post(
        login.value.url, headers={
            "Origin": root, "X-BFF": "1",
            "Cookie": login.value.request.header_value("cookie"),
        }, data=login.value.request.post_data_json,
    )
    assert repeated.status == 401
    page.set_viewport_size({"width": 1280, "height": 900})
    page.reload()
    page.click("#key-list button")
    page.fill("#key-password", password)
    page.click("#key-cancel")
    page.click("#key-list button")
    expect(page.locator("#key-password")).to_have_value("")
    page.fill("#key-password", password)
    page.click("#key-confirm")
    expect(page.locator("#error")).to_contain_text("Passkey revoked")
    with page.expect_response("**/passkeys/login/finish") as retired:
        page.click("#passkey-login")
    assert retired.value.status == 401
    page.context.clear_cookies()
    page.context.add_cookies(original)
    page.reload()
    expect(page.locator("#devices li")).to_have_count(1)
    expect(page.locator("#passkeys")).to_be_visible()
    expect(page.locator("#key-list li")).to_have_count(0)
    page.click("#logout")
    expect(page.locator("#login")).to_be_visible()


if __name__ == "__main__":
    with sync_playwright() as playwright:
        chromium = playwright.chromium.launch(
            executable_path=os.environ.get("CHROMIUM_PATH"), headless=True
        )
        try:
            exercise(chromium)
        finally:
            chromium.close()
