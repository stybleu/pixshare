"""Envoi d'un .zip de photos : comptes et admin seulement ; chaque photo est sortie et envoyée comme une photo
normale ; le reste est ignoré ; le .zip lui-même n'est jamais gardé."""
import io
import os
import zipfile

from PIL import Image
from werkzeug.datastructures import FileStorage

from conftest import csrf
from test_accounts import mails, member, records  # noqa: F401
from pixshare.services import zip_import_service as zips


def png(color=(30, 120, 200), size=(60, 40)):
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, "PNG")
    return buf.getvalue()


def noisy_png(size=(200, 200)):
    buf = io.BytesIO()
    Image.frombytes("RGB", size, os.urandom(size[0] * size[1] * 3)).save(buf, "PNG")
    return buf.getvalue()


def make_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def send(client, name, data, **fields):
    form = {"csrf_token": csrf(client), "file": [(io.BytesIO(data), name)]}
    form.update(fields)
    return client.post("/", data=form, content_type="multipart/form-data", follow_redirects=True).get_data(as_text=True)


def saved_names(app):
    return sorted(meta["original_name"] for meta in records(app).values())


def test_member_zip_gives_one_upload_per_photo(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    archive = make_zip([
        ("plage.png", png()),
        ("vacances/montagne.png", png((200, 40, 40))),
        ("vacances/lac.jpg", png((40, 200, 40))),          # un PNG nommé .jpg passe, comme pour un envoi normal
        ("notes.txt", b"pas une photo"),
        ("autre.zip", make_zip([("cache.png", png())])),   # zip dans le zip : ignoré
        ("__MACOSX/vacances/._lac.jpg", b"\x00\x05\x16\x07"),  # ajouté par un Mac : ignoré sans rien dire
        (".DS_Store", b"\x00"),
    ])
    page = send(c, "photos.zip", archive)
    assert saved_names(app) == ["lac.jpg", "montagne.png", "plage.png"]
    assert "3 photos trouvées" in page and "2 fichiers ignorés" in page and "cache.png" not in str(records(app))
    upload_dir = app.config["UPLOAD_FOLDER"]
    assert not any(name.lower().endswith(".zip") for name in os.listdir(upload_dir))   # le .zip n'est jamais gardé


def test_guests_cannot_send_a_zip(make_app):
    app = make_app()
    page = send(app.test_client(), "photos.zip", make_zip([("a.png", png())]))
    assert records(app) == {} and "réservés aux comptes gratuits" in page


def test_fake_zip_is_refused(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    page = send(c, "photos.zip", b"ceci n'est pas un zip" * 50)
    assert records(app) == {} and "pas un vrai fichier .zip" in page


def test_zip_without_photo(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    page = send(c, "docs.zip", make_zip([("lettre.txt", b"bonjour"), ("script.sh", b"echo")]))
    assert records(app) == {} and "aucune photo trouvée" in page


def test_photo_limit_per_zip(make_app, mails, monkeypatch):
    monkeypatch.setattr(zips, "MAX_PHOTOS", 3)
    app = make_app()
    c = member(app.test_client(), mails)
    page = send(c, "beaucoup.zip", make_zip([(f"p{i}.png", png((i * 40, 0, 0))) for i in range(5)]))
    assert len(records(app)) == 3 and "3 photos au plus par .zip" in page


def test_crop_and_single_photo_filter_are_not_applied_to_every_photo(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    send(c, "deux.zip", make_zip([("a.png", png(size=(80, 40))), ("b.png", png(size=(80, 40)))]),
         crop_box="0.5,0,0.5,1", photo_filter="noir_blanc")
    for meta in records(app).values():
        with Image.open(os.path.join(app.config["UPLOAD_FOLDER"], meta["server_name"])) as im:
            assert im.size == (80, 40)
            r, g, b = im.convert("RGB").getpixel((5, 5))
            assert not (abs(r - g) < 4 and abs(g - b) < 4)
        assert not meta.get("photo_filter")


def test_size_limits_and_lying_sizes():
    bmp = io.BytesIO()
    Image.new("RGB", (500, 500), (10, 10, 10)).save(bmp, "BMP")       # 750 Ko, mais tout petit une fois zippé
    res = zips.expand(FileStorage(io.BytesIO(make_zip([("ok.png", png()), ("lourde.bmp", bmp.getvalue())])), "a.zip"),
                      max_bytes=100_000)
    assert [p.filename for p in res["photos"]] == ["ok.png"] and res["too_big"] == 1
    zips.close_all(res["photos"])
    # le .zip entier plus gros que la limite : refusé
    res = zips.expand(FileStorage(io.BytesIO(make_zip([("bruit.png", noisy_png())])), "b.zip"), max_bytes=1000)
    assert res["error"].startswith("trop volumineux") and not res["photos"]
    # taille annoncée fausse (bombe zip) : la lecture s'arrête à la limite
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("bombe.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 3_000_000)
    data = bytearray(raw.getvalue())
    for marker, offset in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):   # tailles « décompressées » trafiquées
        i = data.find(marker)
        data[i + offset:i + offset + 4] = (100).to_bytes(4, "little")
    res = zips.expand(FileStorage(io.BytesIO(bytes(data)), "c.zip"), max_bytes=200_000)
    assert not res["photos"] and (res["too_big"] or res["ignored"])
    zips.close_all(res["photos"])


def test_zip_and_photos_in_the_same_send(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    form = {"csrf_token": csrf(c), "file": [(io.BytesIO(make_zip([("dedans.png", png())])), "lot.zip"),
                                             (io.BytesIO(png((0, 0, 0))), "seule.png")]}
    c.post("/", data=form, content_type="multipart/form-data").close()
    assert saved_names(app) == ["dedans.png", "seule.png"]
