"""Check the private invitation demo against the loopback Rust fixture."""
import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

from passkeys import codes


class DemoAssets(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def exercise(page, origin):
    root = os.environ["INVITE_TEST_ORIGIN"]
    password = os.environ["INVITE_TEST_PASSWORD"]
    factor = codes(os.environ["INVITE_TEST_SEED"])
    page.goto(origin + "index.html")
    page.fill("#api-base", root)
    page.click("summary")
    page.fill("#admin-email", os.environ["INVITE_TEST_EMAIL"])
    email = page.input_value("#email")
    for cancel in [True, False]:
        code = next(factor)
        page.fill("#admin-password", password)
        page.fill("#admin-totp", code)
        with page.expect_response("**/auth/login") as login:
            page.click("#issue")
        expect(page.locator("#recipient")).to_have_text(email)
        expect(page.locator("#admin-password")).to_have_value("")
        expect(page.locator("#admin-totp")).to_have_value("")
        expect(page.locator("#proof-password")).to_have_value("")
        assert page.evaluate("document.querySelector('dialog').scrollWidth <= innerWidth")
        page.fill("#proof-password", password)
        if not cancel:
            # A code consumed at login cannot issue an invitation.
            token = login.value.json()["access_token"]
            replay = page.request.post(
                root + "/api/v1/admin/invitations",
                headers={"Authorization": "Bearer " + token},
                data={"email": email, "proof": {"password": password, "totp": code}},
            )
            assert replay.status == 401
            page.fill("#proof-totp", next(factor))
        with page.expect_response("**/auth/logout") as logout:
            page.click('dialog button[value="cancel"]' if cancel else 'dialog button[value="issue"]')
        assert logout.value.status == 204
        expect(page.locator("#proof-password")).to_have_value("")
        expect(page.locator("#proof-totp")).to_have_value("")
        expect(page.locator("#issue")).to_be_enabled()
        if cancel:
            expect(page.locator("#invitation")).to_have_value("")
    expect(page.locator("#notice")).to_contain_text("Invitation ready")
    invitation = page.input_value("#invitation")
    assert len(invitation) == 64
    assert invitation not in page.inner_text("#log")
    assert password not in page.inner_text("#log")
    with page.expect_response("**/auth/register") as registration:
        page.click("#run-all")
    assert registration.value.status == 201
    expect(page.locator("#run-all")).to_be_enabled(timeout=45000)
    assert invitation not in page.inner_text("#log")
    assert not page.locator(".badge.unexpected").count()


if __name__ == "__main__":
    assets = Path(__file__).resolve().parents[3] / "frontend"
    handler = partial(DemoAssets, directory=str(assets))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server, sync_playwright() as playwright:
        Thread(target=server.serve_forever, daemon=True).start()
        origin = f"http://127.0.0.1:{server.server_port}/"
        browser = playwright.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
        try:
            page = browser.new_page(viewport={"width": 360, "height": 820})
            exercise(page, origin)
        finally:
            server.shutdown()
            browser.close()
