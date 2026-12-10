"""Fichiers à vérifier mis en évidence : badge sur « Fichiers » partout dans l'admin, en tête de liste,
encadrés, et un filtre pour ne voir qu'eux."""
import io

from PIL import Image

from conftest import login
from test_accounts import upload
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
