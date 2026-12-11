"""Fichier que personne ne regarde pendant 30 jours : supprimé (les robots ne comptent pas) ;
les comptes sont prévenus par mail 5 jours avant, et une vraie vue repousse la suppression."""
import io
from datetime import timedelta

from PIL import Image

from conftest import login
from test_accounts import mails, member, upload  # noqa: F401  (fixture des mails)
from pixshare.services import file_service, json_services, usage_tracking_service
from pixshare.services.time_service import utcnow


def jpeg():
    buf = io.BytesIO()
    Image.new("RGB", (40, 30), (120, 60, 200)).save(buf, "JPEG")
    return buf.getvalue()


def age(app, name, days, views=(), bots=()):
    """Fait comme si le fichier avait été mis en ligne il y a `days` jours, avec des vues à ces âges-là."""
    with app.app_context():
        db = json_services.load_db()
        file_id = next(k for k, m in db.items() if m.get("original_name") == name)
        then = (utcnow() - timedelta(days=days)).isoformat(timespec="seconds")
        db[file_id].update(uploaded_at=then, moderated_at=then, expires_at=(utcnow() + timedelta(days=300)).isoformat())
        json_services.save_db(db)
        usage = usage_tracking_service.load_usage()
        events = [{"at": (utcnow() - timedelta(days=d)).isoformat(timespec="seconds"), "access_type": "viewer",
                   "source_category": "direct"} for d in views]
        events += [{"at": (utcnow() - timedelta(days=d)).isoformat(timespec="seconds"), "access_type": "raw",
                    "source_category": "preview_bot"} for d in bots]
        usage[file_id] = {"events": events}
        usage_tracking_service.save_usage(usage)
        return file_id


def rule_since(app, days):
    """La règle existe depuis `days` jours (sinon rien n'est compté comme « sans vue » avant 30 jours)."""
    with app.app_context():
        path = json_services._json_path("inactive_rule.json")
        json_services._write_json_file(path, {"since": (utcnow() - timedelta(days=days)).isoformat(timespec="seconds")})


def status(app, file_id):
    with app.app_context():
        return json_services.load_db()[file_id]


def test_unseen_files_are_removed_and_members_warned(make_app, mails):
    app = make_app()
    user = member(app.test_client(), mails)
    guest = app.test_client()
    upload(guest, "oubliee.jpg", data=jpeg())
    upload(guest, "regardee.jpg", data=jpeg())
    upload(user, "membre.jpg", data=jpeg())
    old = age(app, "oubliee.jpg", 40, bots=(1, 2))                  # seulement des robots : inactif
    seen = age(app, "regardee.jpg", 40, views=(10,))                # vue il y a 10 jours : gardée
    warned = age(app, "membre.jpg", 27)                             # membre, 27 jours sans vue : prévenu
    rule_since(app, 60)
    before = len(mails)
    with app.test_request_context():
        assert file_service.cleanup_inactive(force=True) == 1
    assert status(app, old)["status"] == "deleted" and status(app, old)["delete_reason"] == "inactive"
    assert status(app, seen)["status"] == "active" and status(app, warned)["status"] == "active"
    assert len(mails) == before + 1 and "membre.jpg" in str(mails[-1]) and "5 jours" in str(mails[-1])
    with app.test_request_context():
        file_service.cleanup_inactive(force=True)
    assert len(mails) == before + 1                                 # pas deux fois le même mail
    admin = login(app.test_client())
    assert "vu par personne pendant 30 jours" in admin.get("/admin").get_data(as_text=True)


def test_no_mass_deletion_on_the_day_of_the_update(make_app):
    app = make_app()
    upload(app.test_client(), "ancienne.jpg", data=jpeg())
    old = age(app, "ancienne.jpg", 200)                             # en ligne depuis 200 jours, jamais vue
    with app.test_request_context():
        assert file_service.cleanup_inactive(force=True) == 0       # la règle vient d'arriver : on attend 30 jours
    assert status(app, old)["status"] == "active"


def test_member_file_is_kept_until_warned_5_days_before(make_app, mails):
    app = make_app()
    user = member(app.test_client(), mails)
    upload(user, "longue.jpg", data=jpeg())
    file_id = age(app, "longue.jpg", 45)                             # 45 jours sans vue, jamais prévenu
    rule_since(app, 90)
    with app.test_request_context():
        assert file_service.cleanup_inactive(force=True) == 0        # d'abord le mail…
    assert status(app, file_id)["status"] == "active" and "longue.jpg" in str(mails[-1])
    with app.app_context():                                          # …5 jours plus tard, toujours aucune vue
        db = json_services.load_db()
        db[file_id]["inactive_warned_at"] = (utcnow() - timedelta(days=6)).isoformat(timespec="seconds")
        json_services.save_db(db)
    with app.test_request_context():
        assert file_service.cleanup_inactive(force=True) == 1
    assert status(app, file_id)["delete_reason"] == "inactive"
