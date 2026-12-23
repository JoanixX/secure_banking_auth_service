"""Run from the Rust fixture against an isolated loopback account."""
import os
from playwright.sync_api import expect, sync_playwright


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
    page.goto(root + "/account")
    page.fill("#email", os.environ["PORTAL_TEST_EMAIL"])
    page.fill("#password", password)
    page.click("#login .primary")
    page.click("#add-key")
    page.fill("#key-name", "Work laptop")
    page.fill("#key-password", password)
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
    page.set_viewport_size({"width": 1280, "height": 900})
    page.reload()
    page.click("#key-list button")
    page.fill("#key-password", password)
    page.click("#key-cancel")
    page.click("#key-list button")
    expect(page.locator("#key-password")).to_have_value("")
    page.fill("#key-password", password)
    page.click("#key-confirm")
    expect(page.locator("#key-status")).to_contain_text("Passkey revoked")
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
