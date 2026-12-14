"""Images interdites (refus permanent par empreinte) et blocages de plus en plus longs."""
import io
from datetime import datetime, timezone

from PIL import Image, ImageDraw

from conftest import csrf, login
from pixshare.services import abuse_service, image_ban_service, json_services
from test_nsfw_moderation import FakeDetector, fake_nudenet  # noqa: F401
from test_accounts import mails  # noqa: F401

VISITOR = {"REMOTE_ADDR": "203.0.113.50"}


def explicit_png(size=(400, 300)):
    """Image « explicite » pour le faux NudeNet (≥ 40 % de rouge vif) avec des détails pour l'empreinte visuelle."""
    im = Image.new("RGB", size, (230, 20, 20))
    d = ImageDraw.Draw(im)
    w, h = size
    for i in range(6):
        d.rectangle([i * w // 6, int(h * 0.65), i * w // 6 + w // 12, h], fill=(20 + 40 * i, 200 - 30 * i, 60))
    d.ellipse([w // 8, h // 8, w // 3, h // 2], fill=(250, 240, 230))
    return im


def png(im):
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return buf.getvalue()


def send(client, data, name="a.png"):
    resp = client.post("/", data={"csrf_token": csrf(client), "file": (io.BytesIO(data), name)},
                       content_type="multipart/form-data", environ_overrides=VISITOR)
    resp.close()  # analyse NudeNet « après la réponse »
    return resp


def records(app):
    with app.app_context():
        return json_services.load_db()


def test_rejected_image_is_refused_forever_without_nudenet(make_app):
    app = make_app(MODERATION_PENDING_IMAGES=True)
    client = app.test_client()
    data = png(explicit_png())
    send(client, data)
    assert [m["status"] for m in records(app).values()] == ["deleted"]
    with app.app_context():
        assert len(image_ban_service.list_banned()) == 1
    calls = FakeDetector.calls
    resp = send(client, data)
    page = client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "déjà été refusée" in page
    assert len(records(app)) == 1 and FakeDetector.calls == calls  # rien d'enregistré, NudeNet pas sollicité


def test_retouched_copy_goes_to_review_without_nudenet(make_app):
    app = make_app(MODERATION_PENDING_IMAGES=True)
    client = app.test_client()
    send(client, png(explicit_png()))
    calls = FakeDetector.calls
    smaller = explicit_png().resize((200, 150))
    buf = io.BytesIO()
    smaller.save(buf, "JPEG", quality=70)
    send(client, buf.getvalue(), "copie.jpg")
    copy = [m for m in records(app).values() if m["original_name"] == "copie.jpg"][0]
    assert copy["status"] == "pending" and copy["moderation_decision"] == "manual_review"
    assert copy["moderation_label"] == "deja_refusee" and FakeDetector.calls == calls


def test_admin_cgu_deletion_bans_but_user_deletion_does_not(make_app):
    app = make_app(NSFW_AUTO_MODERATION=False)
    client = app.test_client()
    send(client, png(explicit_png()), "a.png")
    send(client, png(explicit_png((300, 300))), "b.png")
    ids = {m["original_name"]: fid for fid, m in records(app).items()}
    admin = login(app.test_client())
    admin.post("/admin/delete", data={"csrf_token": csrf(admin, "/admin"), "file_id": ids["a.png"], "delete_reason": "non_respect_cgu"})
    admin.post("/admin/delete", data={"csrf_token": csrf(admin, "/admin"), "file_id": ids["b.png"], "delete_reason": "admin_delete"})
    with app.app_context():
        assert len(image_ban_service.list_banned()) == 1
        sha = image_ban_service.list_banned()[0]["sha256"]
    page = admin.get("/admin/blocked-ips").get_data(as_text=True)
    assert "Images interdites (1)" in page
    admin.post("/admin/banned-images/remove", data={"csrf_token": csrf(admin, "/admin/blocked-ips"), "sha256": sha})
    with app.app_context():
        assert image_ban_service.list_banned() == []


def test_uniform_images_never_match_visually(tmp_path):
    p = tmp_path / "blanc.png"
    Image.new("RGB", (50, 50), "white").save(p)
    assert image_ban_service.visual_hash(str(p)) is None


def test_repeat_offenders_get_longer_blocks(make_app):
    app = make_app()
    ip = "198.51.100.66"
    hours = []
    with app.app_context():
        for _round in range(3):
            for _ in range(3):
                abuse_service.record_rejection(ip)
            until = datetime.fromisoformat(json_services.load_blocked_info()[ip]["until"])
            hours.append(round((until - datetime.now(timezone.utc)).total_seconds() / 3600))
            json_services.save_blocked([])  # fin du blocage
    assert hours == [24, 168, 720]


def _member_rules_allow_red(app):
    """Réglages différents : chez les membres, seul le sexe masculin découvert compte (le « rouge » passe)."""
    from pixshare.services import settings_service
    with app.app_context():
        s = settings_service.load_settings()
        s.update(nsfw_auto_moderation=True, admin_absent_mode=False, nsfw_member_classes=["MALE_GENITALIA_EXPOSED"])
        settings_service.save_settings(s)


def test_guest_refusal_only_bans_the_image_for_guests(make_app, mails):
    from test_accounts import member
    app = make_app(MODERATION_PENDING_IMAGES=True)
    _member_rules_allow_red(app)
    data = png(explicit_png())
    send(app.test_client(), data)                                   # invité : refusée par NudeNet
    with app.app_context():
        (entry,) = image_ban_service.list_banned()
        assert entry["scope_label"] == "Invités seulement"

    user = member(app.test_client(), mails)
    send(user, data, "plage.png")                                   # membre : ses réglages à lui décident
    meta = [m for m in records(app).values() if m["original_name"] == "plage.png"][0]
    assert meta["status"] == "active"

    other_guest = app.test_client()                                 # un autre invité : toujours refusée
    before = len(records(app))
    resp = send(other_guest, data)
    assert "déjà été refusée" in other_guest.get(resp.headers["Location"]).get_data(as_text=True)
    assert len(records(app)) == before


def test_old_guest_bans_without_scope_are_read_as_guests_only(make_app, mails):
    from test_accounts import member
    app = make_app(MODERATION_PENDING_IMAGES=True)
    _member_rules_allow_red(app)
    data = png(explicit_png())
    send(app.test_client(), data)
    with app.app_context():                                         # interdiction enregistrée avant ce changement
        stored = json_services.load_json(image_ban_service.BANNED_FILE, {})
        for entry in stored["sha256"].values():
            entry.pop("scope", None)
        json_services.save_json(image_ban_service.BANNED_FILE, stored)
    user = member(app.test_client(), mails)
    send(user, data, "plage.png")
    assert [m["status"] for m in records(app).values() if m["original_name"] == "plage.png"] == ["active"]


def test_admin_refusal_and_member_refusal_ban_everyone(make_app, mails):
    from test_accounts import member
    app = make_app(MODERATION_PENDING_IMAGES=True)
    _member_rules_allow_red(app)
    data = png(explicit_png())
    send(app.test_client(), data)                                   # invités seulement…
    with app.app_context():
        sha = image_ban_service.list_banned()[0]["sha256"]
        path = app.config["UPLOAD_FOLDER"] + "/x.png"
        open(path, "wb").write(data)
        image_ban_service.ban_file(path, "non_respect_cgu", "", "x")  # … puis refusée par l'admin : tout le monde
        image_ban_service.ban_file(path, "auto:non_respect_cgu", "", "y", image_ban_service.GUESTS)  # pas d'assouplissement
        (entry,) = image_ban_service.list_banned()
        assert entry["sha256"] == sha and entry["scope_label"] == "Tout le monde"
    user = member(app.test_client(), mails)
    resp = send(user, data, "plage.png")
    assert not [m for m in records(app).values() if m["original_name"] == "plage.png"]
    assert "déjà été refusée" in user.get(resp.headers["Location"]).get_data(as_text=True)
