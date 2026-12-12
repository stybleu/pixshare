"""Compte inutilisé pendant 6 mois : prévenu par mail un mois avant, puis chaque semaine, puis fermé ;
il suffit de revenir pour le garder ; jamais de fermeture sans mail parti."""
from datetime import timedelta

from conftest import login
from test_accounts import mails, member  # noqa: F401  (fixture des mails)
from pixshare.services import account_inactivity_service as idle, account_service, json_services
from pixshare.services.json_services import _json_lock, save_json
from pixshare.services.time_service import utcnow


def ago(days):
    return (utcnow() - timedelta(days=days)).isoformat(timespec="seconds")


def set_account(app, **changes):
    with app.app_context(), _json_lock:
        data = account_service._load()
        for rec in data["accounts"].values():
            rec.update(changes)
        save_json(account_service.ACCOUNTS_FILE, data)


def unused_for(app, days):
    """Fait comme si le compte n'avait rien fait depuis `days` jours (création, connexion, visites)."""
    with app.app_context(), _json_lock:
        data = account_service._load()
        for rec in data["accounts"].values():
            rec.update(created_at=ago(days), confirmed_at=ago(days), last_login_at=ago(days))
            rec.pop("last_upload_at", None)
            for device in rec.get("devices") or []:
                device["seen"] = ago(days)
        save_json(account_service.ACCOUNTS_FILE, data)


def rule_since(app, days):
    with app.app_context():
        path = json_services._json_path(idle.RULE_FILE)
        json_services._write_json_file(path, {"since": ago(days)})


def account(app):
    with app.app_context():
        return next(iter(account_service._load()["accounts"].values()), None)


def run(app):
    with app.test_request_context():
        return idle.run(force=True)


def test_unused_account_warned_reminded_then_closed(make_app, mails):
    app = make_app()
    member(app.test_client(), mails)
    rule_since(app, 400)
    unused_for(app, 160)                                     # 5 mois et quelques : premier mail
    before = len(mails)
    assert run(app) == 0
    assert len(mails) == before + 1 and "sera fermé le" in mails[-1]["subject"]
    assert "Garder mon compte" in mails[-1]["body"] and "/connexion" in mails[-1]["body"]
    assert account(app)["close_warned_for"]
    admin = login(app.test_client())
    assert "fermeture le" in admin.get("/admin/comptes").get_data(as_text=True)

    assert run(app) == 0 and len(mails) == before + 1        # pas deux mails la même semaine
    set_account(app, close_reminded_at=ago(7.1))             # une semaine plus tard : rappel
    assert run(app) == 0 and len(mails) == before + 2 and "rappel" in mails[-1]["subject"]

    set_account(app, close_on=ago(0.01))                     # date de fermeture passée
    assert run(app) == 1
    assert account(app) is None and "a été fermé" in mails[-1]["subject"]


def test_coming_back_keeps_the_account(make_app, mails):
    app = make_app()
    member(app.test_client(), mails)
    rule_since(app, 400)
    unused_for(app, 170)
    run(app)
    assert account(app)["close_warned_for"]
    set_account(app, last_login_at=ago(0))                   # il s'est reconnecté
    set_account(app, close_on=ago(1))
    assert run(app) == 0 and account(app) is not None
    assert "close_warned_for" not in account(app)
    with app.app_context():
        assert idle.closing_dates() == {}


def test_never_closed_without_a_mail_or_before_the_rule(make_app, mails, monkeypatch):
    app = make_app()
    member(app.test_client(), mails)
    unused_for(app, 300)
    rule_since(app, 10)                                      # règle toute récente : rien avant 6 mois
    before = len(mails)
    assert run(app) == 0 and len(mails) == before and "close_warned_for" not in account(app)

    rule_since(app, 400)
    monkeypatch.setattr(account_service, "_send", lambda *a, **k: False)   # le mail ne part pas
    assert run(app) == 0 and "close_warned_for" not in account(app)
    assert run(app) == 0 and account(app) is not None


def test_close_date_leaves_a_full_month_after_the_first_mail(make_app, mails):
    app = make_app()
    member(app.test_client(), mails)
    rule_since(app, 400)
    unused_for(app, 300)                                     # déjà plus de 6 mois : quand même un mois de délai
    run(app)
    with app.app_context():
        close_on = idle.closing_dates()
    (when,) = close_on.values()
    assert when > (utcnow() + timedelta(days=29)).isoformat()


def test_accounts_with_a_running_plan_are_left_alone(make_app, mails):
    app = make_app()
    member(app.test_client(), mails)
    rule_since(app, 400)
    unused_for(app, 300)
    set_account(app, plan={"name": "Ami", "max_mb": 50})
    before = len(mails)
    assert run(app) == 0 and len(mails) == before
