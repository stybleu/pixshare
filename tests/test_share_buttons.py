"""Boutons de partage (X, Facebook, Instagram) sur les pages d'une image."""
from urllib.parse import quote

from test_accounts import records, upload


def test_share_buttons(make_app):
    app = make_app()
    c = app.test_client()
    upload(c, "vacances.png")
    fid = next(iter(records(app)))
    home = c.get("/").get_data(as_text=True)
    assert "Partager sur" in home and "twitter.com/intent/tweet?url=" in home
    assert "facebook.com/sharer/sharer.php?u=" in home and "data-share-photo-btn" in home
    assert home.count("window.psShareReady = true") == 1
    page = c.get(f"/file/{fid}").get_data(as_text=True)
    assert quote(f"http://localhost/file/{fid}", safe="/") in page and "data-share-photo-btn" in page
    other = app.test_client().get(f"/image/{fid}").get_data(as_text=True)
    assert quote(f"http://localhost/image/{fid}", safe="/") in other and "Instagram" in other
    assert "connect.facebook.net" not in page + home + other and "platform.twitter.com" not in page + home + other
