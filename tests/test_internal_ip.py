"""Les adresses internes (127.0.0.1, réseau privé) ne se bloquent jamais : c'est le serveur lui-même."""
import json

from conftest import login
from pixshare.services import json_services
from pixshare.services.request_service import is_internal_ip

GPT = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"


def test_internal_addresses_are_detected():
    assert is_internal_ip("127.0.0.1") and is_internal_ip("10.0.0.5") and is_internal_ip("192.168.1.9") and is_internal_ip("::1")
    assert not is_internal_ip("66.249.66.1") and not is_internal_ip("2a01:cb00::1") and not is_internal_ip("pas une ip")


def test_blocked_internal_ip_is_never_refused_and_flagged_in_live(make_app):
    app = make_app()
    admin = login(app.test_client())
    with app.app_context():
        json_services.block_ip("127.0.0.1", "ancien blocage", 24)
    r = app.test_client().get("/cgu", headers={"User-Agent": GPT}, environ_overrides={"REMOTE_ADDR": "127.0.0.1"})
    assert r.status_code == 200
    d = json.loads(admin.get("/admin/live.json").get_data(as_text=True))
    assert any(b["ip"] == "127.0.0.1" and b["internal"] is True for b in d["robots"])
