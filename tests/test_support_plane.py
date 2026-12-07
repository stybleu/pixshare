"""Petit avion « Soutenez PixShare » : seulement avec un lien de dons, coupable dans l'admin, jamais dans l'admin."""
from conftest import csrf, login
from test_guest_pass import settings


def test_plane_needs_a_link_and_can_be_switched_off(make_app):
    app = make_app()
    settings(app, support_url="")
    page = app.test_client().get("/").get_data(as_text=True)
    assert 'id="planeFly"' not in page or "ko-fi" in page            # lien par défaut possible (variable SUPPORT_URL)
    settings(app, support_url="https://ko-fi.com/stybleu")
    page = app.test_client().get("/").get_data(as_text=True)
    assert 'id="planeFly"' in page and "Soutenez PixShare" in page and 'href="https://ko-fi.com/stybleu"' in page
    admin = login(app.test_client())
    assert 'id="planeFly"' not in admin.get("/admin/settings").get_data(as_text=True)   # jamais dans l'admin
    admin.post("/admin/settings/support", data={"csrf_token": csrf(admin, "/admin/settings"),
                                                "support_url": "https://ko-fi.com/stybleu"})          # case décochée
    assert 'id="planeFly"' not in app.test_client().get("/").get_data(as_text=True)
    admin.post("/admin/settings/support", data={"csrf_token": csrf(admin, "/admin/settings"),
                                                "support_url": "https://ko-fi.com/stybleu", "support_plane": "1"})
    assert 'id="planeFly"' in app.test_client().get("/").get_data(as_text=True)
