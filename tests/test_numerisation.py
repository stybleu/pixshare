"""Numérisation à part (sans compte : une option avancée) ; rendu « Telle quelle » conseillé pour une page
colorée ; filtres les plus simples libres sans compte ; rendus qui gardent photos et logos."""
import io

import numpy as np
from PIL import Image, ImageDraw

from conftest import csrf
from test_accounts import records, upload
from test_guest_pass import settings
from pixshare.services import photo_filter_service as pf

PAGE = [(250, 140), (930, 190), (890, 820), (190, 740)]


def page_photo(page_color, table=(110, 72, 40), ink=(35, 35, 40)):
    img = Image.new("RGB", (1200, 900), table)
    d = ImageDraw.Draw(img)
    d.polygon(PAGE, fill=page_color)
    for i in range(10):
        d.line([(320, 260 + i * 45), (820, 290 + i * 45)], fill=ink, width=4)
    return img


def jpeg(img):
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=92)
    return buf.getvalue()


def test_light_sheet_gets_scan_colored_page_gets_telle_quelle():
    white = page_photo((236, 232, 224))
    corners, found = pf.detect_corners(white)
    assert found and pf.suggest_mode(white, corners) == "scan"
    for color, table in (((20, 40, 120), (200, 190, 170)), ((200, 30, 40), (50, 45, 40)), ((250, 220, 60), (90, 80, 70))):
        img = page_photo(color, table=table, ink=(255, 255, 255))
        corners, found = pf.detect_corners(img)
        assert found and pf.suggest_mode(img, corners) == "telle"
        page = np.asarray(pf.straighten(img, corners, "telle"), dtype=np.float32)
        assert np.abs(np.median(page.reshape(-1, 3), axis=0) - color).max() < 25   # les couleurs restent


def test_corners_endpoint_suggests_the_mode(make_app):
    app = make_app()
    guest = app.test_client()
    resp = guest.post("/outils/document/coins", data={"csrf_token": csrf(guest), "image": (io.BytesIO(jpeg(
        page_photo((20, 40, 120), table=(200, 190, 170), ink=(255, 255, 255)))), "a.jpg")}, content_type="multipart/form-data")
    assert resp.status_code == 200 and resp.get_json()["found"] is True and resp.get_json()["mode"] == "telle"


def test_basic_filters_are_free_scanning_uses_an_option(make_app):
    app = make_app()
    settings(app, guest_pass_per_hour=2)
    guest = app.test_client()
    page = guest.get("/").get_data(as_text=True)
    assert 'id="docStart"' in page and "📄 Numériser un document ⭐" in page           # proposée, marquée ⭐
    upload(guest, "nb.jpg", data=jpeg(Image.new("RGB", (60, 40), (200, 60, 30))), photo_filter="noir_blanc")
    assert "Il vous reste <strong>2 utilisations</strong>" in guest.get("/").get_data(as_text=True)  # filtre simple : libre
    upload(guest, "page.jpg", data=jpeg(page_photo((236, 232, 224))), photo_filter="document", doc_mode="telle")
    metas = {m["original_name"]: m for m in records(app).values()}
    assert metas["nb.jpg"]["photo_filter"] == "noir_blanc" and metas["page.jpg"]["document_scan"] is True
    assert "Il vous reste <strong>1 utilisation</strong>" in guest.get("/").get_data(as_text=True)   # numérisation : une option


def test_renders_keep_printed_photos_and_remove_shadows():
    img = page_photo((236, 232, 224))
    ImageDraw.Draw(img).polygon([(400, 560), (600, 575), (595, 700), (395, 690)], fill=(30, 60, 160))   # photo bleue
    shade = np.linspace(1.0, 0.6, 1200, dtype=np.float32)[None, :, None]                          # ombre à droite
    img = Image.fromarray((np.asarray(img, dtype=np.float32) * shade).clip(0, 255).astype("uint8"))
    corners = [[x / 1200, y / 900] for x, y in PAGE]
    color = np.asarray(pf.straighten(img, corners, "couleur"), dtype=np.float32)
    lum = color.mean(axis=2)
    assert np.percentile(lum, 60) > 235                                     # papier blanc, même dans l'ombre
    assert ((color[..., 2] - color[..., 0]) > 80).mean() > 0.03             # la photo bleue est restée bleue
    scan = np.asarray(pf.straighten(img, corners, "scan").convert("L"), dtype=np.float32)
    assert np.percentile(scan, 60) > 240 and (scan < 80).mean() > 0.05      # fond blanc, photo et texte gardés


def test_page_with_folded_corner_and_shadow_is_found():
    # Feuille dense en texte sur un fond gris foncé, coin haut droit plié, ombre en bas, bord droit près du cadre
    rng = np.random.default_rng(4)
    img = Image.fromarray(rng.normal(55, 9, (1400, 1050, 3)).clip(0, 255).astype("uint8"))
    d = ImageDraw.Draw(img)
    tl, tr, br, bl = (95, 120), (1015, 105), (1035, 1315), (105, 1330)
    d.polygon([tl, (tr[0] - 95, tr[1] + 1), (tr[0] + 2, tr[1] + 85), br, bl], fill=(232, 232, 236))   # coin plié
    for row in range(60):
        y = 220 + row * 17
        x = 160
        while x < 940:
            wl = int(rng.integers(15, 70))
            d.rectangle([x, y, x + wl, y + 6], fill=(70, 70, 80))
            x += wl + 10
    arr = np.asarray(img, dtype=np.float32)
    yy, xx = np.mgrid[0:1400, 0:1050]
    arr *= (1 - 0.38 * np.exp(-(((xx - 470) / 300) ** 2 + ((yy - 1120) / 140) ** 2)))[..., None]   # ombre
    corners, found = pf.detect_corners(Image.fromarray(arr.clip(0, 255).astype("uint8")))
    truth = np.array([tl, tr, br, bl], dtype=np.float64) / [1050, 1400]
    assert found and np.abs(np.array(corners) - truth).max() < 0.02                  # le vrai coin, même plié
