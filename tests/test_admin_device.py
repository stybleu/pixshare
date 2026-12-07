"""Admin réservé à un seul appareil : ailleurs, l'admin, sa connexion et les liens des mails de modération
sont fermés ; changement d'appareil confirmé par mail (adresse des alertes) ; secours ADMIN_DEVICE_RESET."""
import re
from urllib.parse import urlparse

from conftest import ADMIN_PASS, ADMIN_USER, csrf, login
from pixshare.routes import admin_routes

COOKIE = "pixshare_admin_device"


def reserve(client):
    resp = client.post("/admin/settings/appareil", data={"csrf_token": csrf(client, "/admin/settings"), "action": "reserve"})
    assert resp.status_code == 302 and COOKIE in resp.headers.get("Set-Cookie", "")


def try_login(client, password=ADMIN_PASS):
    return client.post("/admin/login", data={"csrf_token": csrf(client, "/admin/login"),
                                             "username": ADMIN_USER, "password": password})


def test_reserved_admin_is_closed_on_other_devices(make_app):
    app = make_app()
    phone = login(app.test_client())
    reserve(phone)
    resp = phone.get("/admin")
    assert resp.status_code == 200 and COOKIE in resp.headers.get("Set-Cookie", "")     # cookie renouvelé
    other = app.test_client()
    page = other.get("/admin/login").get_data(as_text=True)
    assert "Admin réservé à un autre appareil" in page and 'name="password"' not in page  # aucun mot de passe à essayer
    try_login(other)                                                                    # même les bons identifiants…
    assert other.get("/admin").status_code == 404
    for path in ("/admin", "/admin/settings", "/admin/blocked-ips", "/moderation/abc", "/moderation/abc/image"):
        assert other.get(path).status_code == 404                                       # …mais rien ne s'ouvre
    thief = app.test_client()                                                           # session admin copiée
    with phone.session_transaction() as s:
        stolen = dict(s)
    with thief.session_transaction() as s:
        s.update(stolen)
    assert thief.get("/admin").status_code == 404
    assert phone.get("/admin/settings").status_code == 200


def test_change_device_confirmed_by_mail(make_app, monkeypatch):
    sent = []
    monkeypatch.setattr(admin_routes, "mail_configured", lambda: True)
    monkeypatch.setattr(admin_routes, "send_mail_now", lambda subject, body, **kw: (sent.append(body), (True, ""))[1])
    app = make_app()
    phone = login(app.test_client())
    reserve(phone)
    new = app.test_client()
    new.post("/admin/login", data={"csrf_token": csrf(new, "/admin/login")})
    new.post("/admin/login", data={"csrf_token": csrf(new, "/admin/login")})          # pas de second mail tout de suite
    assert len(sent) == 1 and "ignore ce mail" in sent[0]
    path = urlparse(re.search(r"https?://\S+/admin/appareil/\S+", sent[0]).group(0)).path
    page = new.get(path)
    assert page.status_code == 200 and "va devenir le" in page.get_data(as_text=True)
    resp = new.post(path, data={"csrf_token": csrf(new, path)})
    assert resp.status_code == 302 and COOKIE in resp.headers.get("Set-Cookie", "")
    assert len(sent) == 2 and "maintenant réservé" in sent[1]                           # mail d'information
    login(new)
    assert new.get("/admin").status_code == 200
    assert phone.get("/admin").status_code == 404                                       # l'ancien appareil est fermé
    assert new.get(path).status_code == 400                                             # le lien ne resert pas


def test_render_variable_unlocks_then_new_device(make_app, monkeypatch):
    app = make_app()
    phone = login(app.test_client())
    reserve(phone)
    monkeypatch.setenv("ADMIN_DEVICE_RESET", "1")
    new = login(app.test_client())
    assert "ADMIN_DEVICE_RESET est actif" in new.get("/admin/settings").get_data(as_text=True)
    reserve(new)
    monkeypatch.delenv("ADMIN_DEVICE_RESET")
    assert new.get("/admin").status_code == 200 and phone.get("/admin").status_code == 404


def test_mail_requests_are_capped_per_day(make_app, monkeypatch):
    from pixshare.services import admin_device_service as device
    sent = []
    monkeypatch.setattr(admin_routes, "mail_configured", lambda: True)
    monkeypatch.setattr(admin_routes, "send_mail_now", lambda subject, body, **kw: (sent.append(body), (True, ""))[1])
    monkeypatch.setattr(device, "RESEND_AFTER", 0)
    app = make_app()
    reserve(login(app.test_client()))
    other = app.test_client()
    for _ in range(device.MAX_PER_DAY + 3):
        other.post("/admin/login", data={"csrf_token": csrf(other, "/admin/login")})
    assert len(sent) == device.MAX_PER_DAY


def test_release_opens_admin_everywhere(make_app):
    app = make_app()
    phone = login(app.test_client())
    reserve(phone)
    phone.post("/admin/settings/appareil", data={"csrf_token": csrf(phone, "/admin/settings"), "action": "release"})
    other = login(app.test_client())
    assert other.get("/admin").status_code == 200
