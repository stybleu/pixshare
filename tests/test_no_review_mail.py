"""Images à vérifier : aucun mail n'est envoyé à l'admin, elles attendent dans l'admin."""
import time

from test_accounts import mails  # noqa: F401  (mails configurés, envois capturés)
from test_nsfw_moderation import ORANGE, fake_nudenet, image_bytes, only_record, upload  # noqa: F401


def test_image_to_check_sends_no_mail(make_app, mails):
    app = make_app(MODERATION_PENDING_IMAGES=True)
    client = app.test_client()
    upload(client, "doute.png", image_bytes("PNG", [ORANGE]))
    _id, meta = only_record(app)
    assert meta["status"] == "pending" and meta["moderation_decision"] == "manual_review"
    time.sleep(0.2)
    assert not [m for m in mails if "vérifier" in m["subject"]]
    assert client.get("/moderation/un-ancien-lien").status_code == 404
