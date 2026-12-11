"""Journal des connexions aux comptes : réussies (et nouvel appareil), mots de passe ratés, sans IP ni lieu ;
visible dans l'admin, filtrable par compte, effacé avec le compte."""
from conftest import login
from test_accounts import PASSWORD, form_post, login_new_device, mails, member  # noqa: F401  (fixture)
from pixshare.services import account_log_service as journal


def test_login_log_for_admin(make_app, mails):
    app = make_app()
    member(app.test_client(), mails)                                    # inscription confirmée : 1er appareil
    login_new_device(app.test_client(), mails)                          # autre appareil, code par mail
    form_post(app.test_client(), "/connexion", email="alice@example.com", password="pas le bon")
    form_post(app.test_client(), "/connexion", email="personne@example.com", password="pas le bon")  # pas de compte
    with app.test_request_context():
        lines = journal.recent()
    events = [x["label"] for x in lines]
    assert events[0] == "Mot de passe incorrect" and events.count("Mot de passe incorrect") == 1
    assert any(e.startswith("Connexion depuis un nouvel appareil") for e in events)
    assert all(x["email"] == "alice@example.com" for x in lines)
    import json
    with app.app_context():
        raw = json.dumps(journal._load())
    assert "127.0.0.1" not in raw and "ip" not in raw                     # ni adresse IP ni lieu
    admin = login(app.test_client())
    page = admin.get("/admin/comptes").get_data(as_text=True)
    assert "Journal des connexions aux comptes" in page and "❌ Mot de passe incorrect" in page
    account_id = lines[0]["account_id"]
    assert "Journal des connexions aux comptes : alice@example.com" in admin.get(f"/admin/comptes?journal={account_id}").get_data(as_text=True)
    with app.test_request_context():
        from pixshare.services.account_service import delete_account
        delete_account(account_id)
        assert journal.recent() == []                                   # effacé avec le compte


def test_last_activity_counts_uploads_without_new_login(make_app, mails):
    import io
    from PIL import Image
    from test_accounts import upload
    app = make_app()
    user = member(app.test_client(), mails)
    buf = io.BytesIO()
    Image.new("RGB", (30, 20), (90, 90, 200)).save(buf, "JPEG")
    upload(user, "nuit.jpg", data=buf.getvalue())                     # session déjà ouverte : pas de mot de passe
    admin = login(app.test_client())
    page = admin.get("/admin/comptes").get_data(as_text=True)
    assert "dernière activité" in page and "envoi d" in page
