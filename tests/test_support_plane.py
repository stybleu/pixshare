"""Petit avion « Soutenez PixShare » : seulement avec un lien de dons, coupable dans l'admin, jamais dans l'admin."""
from conftest import csrf, login
from test_guest_pass import settings


def test_plane_needs_a_link_and_can_be_switched_off(make_app):
    app = make_app()
    settings(app, support_url="")
    page = app.test_client().get("/").get_data(as_text=True)
    assert 'id="planeFly"' not in page or 'href="/soutenir?d=bouton"' in page   # lien par défaut possible (SUPPORT_URL)
    settings(app, support_url="https://ko-fi.com/stybleu")
    page = app.test_client().get("/").get_data(as_text=True)
    assert 'id="planeFly"' in page and "Soutenez PixShare" in page and 'href="/soutenir?d=avion"' in page
    admin = login(app.test_client())
    assert 'id="planeFly"' not in admin.get("/admin/settings").get_data(as_text=True)   # jamais dans l'admin
    admin.post("/admin/settings/support", data={"csrf_token": csrf(admin, "/admin/settings"),
                                                "support_url": "https://ko-fi.com/stybleu"})          # case décochée
    assert 'id="planeFly"' not in app.test_client().get("/").get_data(as_text=True)
    admin.post("/admin/settings/support", data={"csrf_token": csrf(admin, "/admin/settings"),
                                                "support_url": "https://ko-fi.com/stybleu", "support_plane": "1"})
    assert 'id="planeFly"' in app.test_client().get("/").get_data(as_text=True)


def test_plane_frequency_is_chosen_in_admin(make_app):
    app = make_app()
    admin = login(app.test_client())
    page = admin.get("/admin/settings").get_data(as_text=True)
    assert 'name="support_plane_hours"' in page and "Une fois par semaine" in page
    admin.post("/admin/settings/support", data={"csrf_token": csrf(admin, "/admin/settings"), "support_plane": "1",
                                                "support_url": "https://ko-fi.com/stybleu", "support_plane_hours": "168"})
    assert "const everyHours = 168;" in app.test_client().get("/").get_data(as_text=True)
    admin.post("/admin/settings/support", data={"csrf_token": csrf(admin, "/admin/settings"), "support_plane": "1",
                                                "support_url": "https://ko-fi.com/stybleu", "support_plane_hours": "999"})
    assert "const everyHours = 24;" in app.test_client().get("/").get_data(as_text=True)   # valeur inconnue : 1 jour


def test_mishaps_can_be_switched_off(make_app):
    app = make_app()
    admin = login(app.test_client())
    form = {"csrf_token": csrf(admin, "/admin/settings"), "support_plane": "1",
            "support_url": "https://ko-fi.com/stybleu", "support_plane_hours": "24"}
    admin.post("/admin/settings/support", data={**form, "support_plane_mishaps": "1"})
    page = app.test_client().get("/").get_data(as_text=True)
    assert "const luck = Math.random();" in page and "Aidez-nous" in page
    admin.post("/admin/settings/support", data=form)                                  # case décochée
    assert "const luck = 1;" in app.test_client().get("/").get_data(as_text=True)


def test_support_clicks_are_counted_without_knowing_who(make_app):
    from pixshare.services.visitor_stats_service import summary
    app = make_app()
    settings(app, support_url="https://ko-fi.com/stybleu")
    page = app.test_client().get("/").get_data(as_text=True)
    assert 'href="/soutenir?d=bouton"' in page                                   # le bouton du bas passe par le compteur
    fan = app.test_client()
    ua = {"User-Agent": "Mozilla/5.0 (Linux; Android 14) Chrome/131.0"}
    resp = fan.get("/soutenir?d=avion", headers=ua)
    assert resp.status_code == 302 and resp.headers["Location"] == "https://ko-fi.com/stybleu"
    fan.get("/soutenir?d=bouton", headers=ua)                                    # même personne, même jour
    app.test_client().get("/soutenir?d=crash", headers={"User-Agent": "Mozilla/5.0 (iPhone) Safari/604.1"})
    app.test_client().get("/soutenir?d=avion", headers={"User-Agent": "Googlebot/2.1"})   # robot : pas compté
    login(app.test_client()).get("/soutenir?d=avion", headers=ua)               # admin : pas compté
    with app.test_request_context():
        st = summary(30)["support"]
    assert st["today"] == 3 and st["today_people"] == 2
    assert {r["key"]: r["count"] for r in st["from"]} == {"Avion et sa banderole": 1, "Bouton « Soutenir PixShare » (bas de page)": 1,
                                                       "Bulle après un crash de l'avion": 1}
    admin = login(app.test_client())
    assert "Appuis sur « Soutenir »" in admin.get("/admin/stats").get_data(as_text=True)
    settings(app, support_url="")
    assert app.test_client().get("/soutenir?d=avion").status_code == 302                   # sans lien : retour à l'accueil


def test_soutenir_is_hidden_from_search_engines(make_app):
    assert "Disallow: /soutenir" in make_app().test_client().get("/robots.txt").get_data(as_text=True)
