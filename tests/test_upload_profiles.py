"""Profils d'envoi des comptes : taille, filtre, amélioration, format et qualité, informations de la photo
(tout retirer / sans GPS / tout garder), durée et vues ; un profil par défaut, choisi sur la page d'envoi."""
import io
import os

from PIL import Image

from conftest import csrf
from test_accounts import mails, member, records  # noqa: F401
from pixshare.services import account_service, upload_profile_service as ups


def photo(size=(4000, 3000), color=(200, 60, 40)):
    exif = Image.Exif()
    exif[0x010F] = "Canon"
    exif.get_ifd(0x8769)[0x9003] = "2024:05:01 10:00:00"
    exif.get_ifd(0x8825)[1] = "N"
    exif.get_ifd(0x8825)[2] = (48.0, 51.0, 24.0)
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, "JPEG", exif=exif.tobytes(), quality=90)
    return buf.getvalue()


def new_profile(client, **fields):
    data = {"csrf_token": csrf(client, "/compte/profils"), "name": "Vacances", "max_side": "0", "enhance": "0",
            "filter": "", "filter_strength": "100", "metadata": "retirer", "format": "", "quality": "85",
            "lifetime": "0", "max_views": "0"}
    data.update({k: str(v) for k, v in fields.items()})
    client.post("/compte/profils", data=data).close()


def profiles_of(app):
    with app.app_context():
        rec = next(iter(account_service._load()["accounts"].values()))
        return ups.profiles(rec), ups.default_id(rec)


def send(client, files, **fields):
    data = {"csrf_token": csrf(client), "file": [(io.BytesIO(d), n) for n, d in files]}
    data.update(fields)
    client.post("/", data=data, content_type="multipart/form-data").close()


def saved(app, name_part):
    out = []
    for meta in records(app).values():
        if name_part in meta["original_name"]:
            path = os.path.join(app.config["UPLOAD_FOLDER"], meta["server_name"])
            with Image.open(path) as im:
                exif = im.getexif()
                out.append({"name": meta["server_name"], "format": im.format, "size": im.size,
                            "pixel": im.convert("RGB").getpixel((5, 5)), "make": exif.get(0x010F),
                            "gps": bool(exif.get_ifd(0x8825)), "date": exif.get_ifd(0x8769).get(0x9003),
                            "meta": meta})
    return out


def test_profile_is_applied_to_every_photo_of_the_upload(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    new_profile(c, name="Réseaux", max_side=1280, filter="noir_blanc", metadata="sans_gps", format="webp",
                quality=80, lifetime=10080, max_views=30, make_default=1)
    (profile,), default = profiles_of(app)
    assert default == profile["id"] and profile["max_side"] == 1280
    page = c.get("/compte/profils").get_data(as_text=True)
    assert "Réseaux" in page and "1280 px max" in page and "par défaut" in page

    home = c.get("/").get_data(as_text=True)
    assert 'name="upload_profile"' in home and f'value="{profile["id"]}"' in home and 'data-life="10080"' in home

    send(c, [("plage1.jpg", photo()), ("plage2.jpg", photo())], upload_profile=profile["id"])
    files = saved(app, "plage")
    assert len(files) == 2
    for f in files:
        assert f["format"] == "WEBP" and f["name"].endswith(".webp") and max(f["size"]) == 1280
        r, g, b = f["pixel"]
        assert abs(r - g) < 4 and abs(g - b) < 4                      # noir et blanc, sur chaque photo
        assert f["make"] == "Canon" and f["date"] and not f["gps"]      # gardé, sauf la position
        assert f["meta"].get("photo_filter") == "noir_blanc"


def test_metadata_choices(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    new_profile(c, name="Tout", metadata="garder")
    new_profile(c, name="Rien", metadata="retirer")
    items, _default = profiles_of(app)
    keep, strip = items[0]["id"], items[1]["id"]

    send(c, [("garde.jpg", photo((300, 200)))], upload_profile=keep)
    send(c, [("retire.jpg", photo((300, 200)))], upload_profile=strip)
    send(c, [("aucun.jpg", photo((300, 200)))], upload_profile="")
    (kept,), (stripped,), (none,) = saved(app, "garde"), saved(app, "retire"), saved(app, "aucun")
    assert kept["gps"] and kept["make"] == "Canon" and kept["format"] == "JPEG"
    assert not stripped["gps"] and not stripped["make"]
    assert not none["gps"] and not none["make"] and none["size"] == (300, 200)


def test_default_profile_without_the_choice_field(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    new_profile(c, name="Petit", max_side=800, enhance=20, make_default=1)
    send(c, [("defaut.jpg", photo())])                                 # autre façon d'envoyer : profil par défaut
    (f,) = saved(app, "defaut")
    assert max(f["size"]) == 800


def test_choice_made_when_sending_wins_over_the_profile(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    new_profile(c, name="NB", filter="noir_blanc", make_default=1)
    (profile,), _ = profiles_of(app)
    send(c, [("choix.jpg", photo((300, 200), (40, 90, 220)))], upload_profile=profile["id"], photo_filter="chaud",
         filter_strength="100")
    (f,) = saved(app, "choix")
    assert f["meta"].get("photo_filter") == "chaud"
    r, g, b = f["pixel"]
    assert not (abs(r - g) < 4 and abs(g - b) < 4)


def test_guests_have_no_profiles(make_app):
    app = make_app()
    c = app.test_client()
    assert 'name="upload_profile"' not in c.get("/").get_data(as_text=True)
    assert c.get("/compte/profils").status_code == 302
    send(c, [("invite.jpg", photo((300, 200)))], upload_profile="nimporte")
    (f,) = saved(app, "invite")
    assert f["size"] == (300, 200) and not f["make"] and not f["gps"]


def test_five_profiles_default_and_delete(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    for i in range(6):
        new_profile(c, name=f"P{i}")
    items, default = profiles_of(app)
    assert len(items) == 5 and default == items[0]["id"]               # le 1er devient le profil par défaut
    c.post("/compte/profils/defaut", data={"csrf_token": csrf(c, "/compte/profils"), "profile_id": items[2]["id"]}).close()
    assert profiles_of(app)[1] == items[2]["id"]
    c.post(f"/compte/profils/{items[2]['id']}/supprimer", data={"csrf_token": csrf(c, "/compte/profils")}).close()
    items2, default2 = profiles_of(app)
    assert len(items2) == 4 and default2 == ""
    new_profile(c, id=items2[0]["id"], name="Renommé", max_side=1920)
    assert profiles_of(app)[0][0]["name"] == "Renommé" and profiles_of(app)[0][0]["max_side"] == 1920
