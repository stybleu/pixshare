"""Fichiers à vérifier mis en évidence : badge sur « Fichiers » partout dans l'admin, en tête de liste,
encadrés, et un filtre pour ne voir qu'eux."""
import io

from PIL import Image

from conftest import login
from test_accounts import mails, upload  # noqa: F401  (fixture des mails)
from pixshare.services import json_services


def jpeg(color):
    buf = io.BytesIO()
    Image.new("RGB", (40, 30), color).save(buf, "JPEG")
    return buf.getvalue()


def test_files_to_verify_stand_out(make_app):
    app = make_app()
    guest = app.test_client()
    for name, color in (("douteuse.jpg", (200, 30, 30)), ("signalee.jpg", (30, 200, 30)), ("normale.jpg", (30, 30, 200))):
        upload(guest, name, data=jpeg(color))
    with app.app_context():
        db = json_services.load_db()
        for meta in db.values():
            if meta.get("original_name") == "douteuse.jpg":
                meta.update(status="pending", moderation_decision="manual_review")
            if meta.get("original_name") == "signalee.jpg":
                meta.update(reports=["a", "b"], report_reasons={"violence": 2})
        json_services.save_db(db)
    admin = login(app.test_client())
    page = admin.get("/admin/settings").get_data(as_text=True)
    assert "⚠️ 1</span>" in page and "/admin?voir=a-verifier" in page              # badge visible partout
    page = admin.get("/admin").get_data(as_text=True)
    assert "1 fichier à vérifier" in page and "1 fichier signalé encore en ligne" in page
    first, second, third = (page.index(n) for n in ("douteuse.jpg", "signalee.jpg", "normale.jpg"))
    assert first < second < third                                                   # en tête de liste
    assert "file-card shadow-sm to-review" in page and "file-card shadow-sm reported" in page
    only = admin.get("/admin?voir=a-verifier").get_data(as_text=True)
    assert "douteuse.jpg" in only and "signalee.jpg" in only and "normale.jpg" not in only


def test_active_files_first_newest_first_on_files_and_thumbnails(make_app):
    app = make_app()
    guest = app.test_client()
    for name, color in (("ancienne_active.jpg", (200, 30, 30)), ("expiree.jpg", (30, 200, 30)), ("recente_active.jpg", (30, 30, 200))):
        upload(guest, name, data=jpeg(color))
    with app.app_context():
        db = json_services.load_db()
        for meta in db.values():
            name = meta.get("original_name")
            meta["uploaded_at"] = {"ancienne_active.jpg": "2026-12-01T10:00:00+00:00", "expiree.jpg": "2026-12-09T10:00:00+00:00",
                                   "recente_active.jpg": "2026-12-08T10:00:00+00:00"}[name]
            if name == "expiree.jpg":
                meta["status"] = "expired"
        json_services.save_db(db)
    admin = login(app.test_client())
    for path in ("/admin", "/admin/thumbnails"):
        page = admin.get(path).get_data(as_text=True)
        if "recente_active.jpg" not in page:      # page des miniatures : seulement celles qui en ont une
            continue
        order = [page.index(n) for n in ("recente_active.jpg", "ancienne_active.jpg") if n in page]
        assert order == sorted(order), path                                         # plus récentes d'abord
        assert page.index("✅ En ligne") < page.index("recente_active.jpg")
        if "expiree.jpg" in page:
            assert page.index("ancienne_active.jpg") < page.index("Expirés ou supprimés") < page.index("expiree.jpg")


def test_accounts_show_all_files_sent_and_thumbnails_show_who(make_app, mails):
    from test_accounts import member
    app = make_app()
    user = member(app.test_client(), mails)
    for i in range(3):
        upload(user, f"envoi{i}.jpg", data=jpeg((40 * i, 90, 160)))
    with app.app_context():
        db = json_services.load_db()
        for meta in db.values():
            if meta.get("original_name") == "envoi0.jpg":
                meta["status"] = "expired"                                  # expiré : compte quand même
        json_services.save_db(db)
    upload(app.test_client(), "invite.jpg", data=jpeg((10, 10, 10)))        # sans compte
    admin = login(app.test_client())
    page = admin.get("/admin/comptes").get_data(as_text=True)
    assert "2 fichier(s) en ligne · 3 envoyés au total" in page
    files = admin.get("/admin").get_data(as_text=True)
    assert "👤 alice@example.com" in files and "Sans compte" in files               # page Fichiers aussi
    thumbs = admin.get("/admin/thumbnails").get_data(as_text=True)
    if "envoi1.jpg" in thumbs:                                              # miniatures générées dans ce test
        assert "👤 alice@example.com" in thumbs and "Sans compte" in thumbs
        assert "Utilisation de l'image détectée" in thumbs                       # comme sur la page Fichiers
