# SPDX-License-Identifier: Apache-2.0
"""Exercise real web-panel notification actions against the local mock router."""
from http.server import ThreadingHTTPServer
from threading import Thread

from playwright.sync_api import expect, sync_playwright

from panel_browser import Router


def run_test(url):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 390, "height": 844})
        page.set_default_timeout(8000)
        errors = []
        page.on("pageerror", lambda error: errors.append(error))
        page.clock.install()
        assert page.goto(url + "/panel", wait_until="domcontentloaded").ok
        expect(page).to_have_title("LaLune TUN · Linux")
        expect(page.locator(".brand")).to_have_text("LaLune TUN")
        expect(page.locator(".platform")).to_have_text("Linux")
        expect(page.locator("#add-profile")).to_be_enabled()
        expect(page.locator("#token-state")).to_have_text("Токен не загружен")

        # Native token chooser must remain readable even while disabled.
        token_file = page.locator("#token-file")
        expect(token_file).to_be_enabled()
        style = lambda: token_file.evaluate("""e => {
            const c = getComputedStyle(e, '::file-selector-button');
            return {bg:c.backgroundColor, fg:c.color, radius:c.borderRadius};
        }""")
        assert style()["bg"] == "rgb(247, 232, 78)" and style()["fg"] == "rgb(25, 23, 6)", style()
        assert float(style()["radius"].removesuffix("px")) >= 4
        token_file.evaluate("e => e.disabled = true")
        assert style()["fg"] == "rgb(213, 213, 229)", style()
        assert style()["bg"] == "rgb(53, 55, 74)", style()
        token_file.evaluate("e => e.disabled = false")
        token_file.focus()
        assert token_file.evaluate("e => document.activeElement === e")


        # Success is visible until around five seconds, then automatically clears.
        save = page.get_by_role("button", name="Сохранить настройки")
        save.click()
        settings = page.locator("#settings-message")
        expect(settings).to_have_text("Настройки сохранены")
        expect(settings.get_by_role("button", name="Закрыть уведомление")).to_be_visible()
        page.clock.run_for(4400)
        expect(settings).to_have_text("Настройки сохранены")
        page.clock.run_for(700)
        expect(settings).to_be_empty()
        expect(settings.get_by_role("button")).to_have_count(0)

        # Manual dismissal is immediate and does not submit the form.
        save.click()
        expect(settings).to_have_text("Настройки сохранены")
        writes_before = len(Router.writes)
        settings.get_by_role("button", name="Закрыть уведомление").click()
        expect(settings).to_be_empty()
        assert len(Router.writes) == writes_before
        page.clock.run_for(5100)
        expect(settings).to_be_empty()

        # Errors are timed too. A replacement has its own full five seconds
        # and the older timer cannot remove the replacement.
        token = page.locator("#token-message")
        file = page.locator("#token-file")
        file.set_input_files({
            "name": "invalid.json", "mimeType": "application/json", "buffer": b"{}",
        })
        expect(token).to_contain_text("Token")
        expect(token).to_have_attribute("data-error", "")
        page.clock.run_for(3000)
        file.set_input_files({
            "name": "token.json", "mimeType": "application/json", "buffer": b'{"Token":"mock-test-token"}',
        })
        expect(token).to_have_text("Токен сохранён на роутере")
        expect(token).not_to_have_attribute("data-error", "")
        page.clock.run_for(2300)
        expect(token).to_have_text("Токен сохранён на роутере")
        page.clock.run_for(3000)
        expect(token).to_be_empty()
        # Persistent token status is not a transient notification.
        expect(page.locator("#token-state")).to_have_text("Токен загружен")

        # An invalid profile notice auto-dismisses while the dialog stays open.
        page.get_by_role("button", name="Добавить профиль").click()
        dialog = page.get_by_role("dialog")
        dialog.get_by_role("button", name="Сохранить профиль").click()
        profile_message = page.locator("#profile-message")
        expect(profile_message).to_contain_text("Введите ссылку")
        page.clock.run_for(5100)
        expect(profile_message).to_be_empty()
        expect(dialog).to_be_visible()
        dialog.get_by_role("button", name="Отмена").click()

        # Both phone and desktop widths keep the close button inside the panel.
        for viewport in ({"width": 390, "height": 844}, {"width": 1280, "height": 900}):
            page.set_viewport_size(viewport)
            save.click()
            close = settings.get_by_role("button", name="Закрыть уведомление")
            expect(close).to_be_visible()
            box = close.bounding_box()
            assert box["x"] + box["width"] <= viewport["width"]
            assert box["width"] >= 32 and box["height"] >= 32
            close.click()
            expect(settings).to_be_empty()
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Router) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            run_test(f"http://127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()
            worker.join()
    print("PASS: 5-second auto-dismiss, manual dismiss, replacement timer, persistent status, open dialog, responsive close button")
