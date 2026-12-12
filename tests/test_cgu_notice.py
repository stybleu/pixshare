"""Nouvelles CGU : un mail automatique à chaque membre, une seule fois ; rien pour les visiteurs ;
les comptes créés après la mise à jour ne le reçoivent pas."""
from conftest import login
from test_accounts import mails, member  # noqa: F401  (fixture des mails)
from pixshare.services import account_service, cgu_notice_service
from pixshare.services.json_services import _json_lock, save_json


def test_members_get_the_cgu_mail_once(make_app, mails):
    app = make_app()
    member(app.test_client(), mails)
    with app.app_context(), _json_lock:                      # compte créé avant les nouvelles CGU
        data = account_service._load()
        for rec in data["accounts"].values():
            rec["created_at"] = "2026-11-01T10:00:00+00:00"
        save_json(account_service.ACCOUNTS_FILE, data)
    before = len(mails)
    with app.test_request_context():
        assert cgu_notice_service.send_pending() == 1
        assert cgu_notice_service.send_pending() == 0          # une seule fois
        assert cgu_notice_service.progress() == {"version": "12 décembre 2026", "done": 1, "total": 1}
    assert len(mails) == before + 1 and "30 jours" in mails[-1]["body"] and "6 mois" in mails[-1]["body"]
    assert "/cgu" in mails[-1]["body"]
    admin = login(app.test_client())
    assert "1 / 1" in admin.get("/admin/comptes").get_data(as_text=True)


def test_new_accounts_already_accepted_the_new_cgu(make_app, mails):
    app = make_app()
    member(app.test_client(), mails)
    with app.app_context(), _json_lock:                      # inscrit après le 12 décembre
        data = account_service._load()
        for rec in data["accounts"].values():
            rec["created_at"] = "2026-12-20T10:00:00+00:00"
        save_json(account_service.ACCOUNTS_FILE, data)
    with app.test_request_context():
        assert cgu_notice_service.send_pending() == 0


def test_members_already_told_only_get_what_is_new(make_app, mails):
    app = make_app()
    member(app.test_client(), mails)
    with app.app_context(), _json_lock:                      # déjà prévenu de la mise à jour du 11 décembre
        data = account_service._load()
        for rec in data["accounts"].values():
            rec.update(created_at="2026-11-01T10:00:00+00:00", cgu_notified="2026-12-11")
        save_json(account_service.ACCOUNTS_FILE, data)
    before = len(mails)
    with app.test_request_context():
        assert cgu_notice_service.send_pending() == 1
    body = mails[-1]["body"]
    assert len(mails) == before + 1 and "6 mois" in body and "regarde pendant 30 jours" not in body
