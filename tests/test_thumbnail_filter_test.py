"""Depuis une miniature : tester la photo avec le filtre, sans rien changer à son statut."""
import io
import os

from PIL import Image

from conftest import csrf, login
from pixshare.services import json_services
from pixshare.services.file_service import get_thumbnail_abs_path
from test_nsfw_moderation import FakeDetector, fake_nudenet  # noqa: F401


def png(color, size=(300, 300)):
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, "PNG")
    return buf.getvalue()


def send(client, data, name="photo.png"):
    client.post("/", data={"csrf_token": csrf(client), "file": (io.BytesIO(data), name)},
                content_type="multipart/form-data").close()


def only(app):
    with app.app_context():
        return next(iter(json_services.load_db().items()))


def test_thumbnail_can_be_tested_with_the_filter(make_app):
    app = make_app(MODERATION_PENDING_IMAGES=True)
    send(app.test_client(), png((230, 110, 10)))                  # orange : « douteuse »
    file_id, before = only(app)
    admin = login(app.test_client())
    page = admin.get("/admin/thumbnails").get_data(as_text=True)
    assert "Tester le filtre" in page and f'id="f-{file_id}"' in page

    calls = FakeDetector.calls
    result = admin.post("/admin/nudenet/test", data={"csrf_token": csrf(admin, "/admin/thumbnails"),
                                                     "file_id": file_id}).get_data(as_text=True)
    assert "Fichier du site testé" in result and "analysé sur le fichier d&#39;origine" in result
    assert "Mise de côté (douteuse)" in result and FakeDetector.calls > calls
    assert only(app)[1]["status"] == before["status"]              # rien n'a changé

    with app.app_context():                                        # original parti : la miniature sert
        path = os.path.join(app.config["UPLOAD_FOLDER"], before["server_name"])
        os.remove(path)
        assert os.path.isfile(get_thumbnail_abs_path(file_id))
    result = admin.post("/admin/nudenet/test", data={"csrf_token": csrf(admin, "/admin/thumbnails"),
                                                     "file_id": file_id}).get_data(as_text=True)
    assert "la miniature" in result and "moins précis" in result


def test_unknown_file_is_reported(make_app):
    admin = login(make_app().test_client())
    page = admin.post("/admin/nudenet/test", data={"csrf_token": csrf(admin, "/admin/thumbnails"),
                                                   "file_id": "inconnu"}).get_data(as_text=True)
    assert "Fichier introuvable" in page
