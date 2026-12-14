"""Documents PDF : réservés aux comptes et à l'admin, vérifiés à l'envoi (script, pièce jointe, mot de passe,
50 pages), informations cachées retirées, chaque page passée au filtre, page de partage avec aperçu de la
1re page, Ouvrir et Télécharger."""
import io

from PIL import Image
from pypdf import PdfReader, PdfWriter
from pypdf.generic import DictionaryObject, NameObject, TextStringObject

from conftest import csrf, login
from test_accounts import mails, member, no_guest_pass, records  # noqa: F401
from test_nsfw_moderation import FakeDetector, fake_nudenet  # noqa: F401  (faux NudeNet par couleur)

GREEN, RED, ORANGE = (20, 160, 40), (230, 20, 20), (230, 110, 10)


def pdf_bytes(colors=(GREEN,), author="Jean Dupont", js=False, attachment=False, password="", launch=False):
    pages = [Image.new("RGB", (600, 800), c) for c in colors]
    buf = io.BytesIO()
    pages[0].save(buf, "PDF", save_all=True, append_images=pages[1:], author=author)
    if not (js or attachment or password or launch):
        return buf.getvalue()
    writer = PdfWriter(clone_from=io.BytesIO(buf.getvalue()))
    if js:
        writer.add_js("app.alert('coucou')")
    if attachment:
        writer.add_attachment("virus.exe", b"MZ" + b"\x00" * 50)
    if launch:
        writer.root_object[NameObject("/OpenAction")] = DictionaryObject(
            {NameObject("/S"): NameObject("/Launch"), NameObject("/F"): TextStringObject("calc.exe")})
    if password:
        writer.encrypt(password)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def send(client, name, data):
    resp = client.post("/", data={"csrf_token": csrf(client), "file": (io.BytesIO(data), name)},
                       content_type="multipart/form-data")
    resp.close()   # l'analyse se fait « après la réponse », comme sur le serveur
    return resp


def test_member_shares_a_pdf_with_preview_open_and_download(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    home = c.get("/").get_data(as_text=True)
    assert "application/pdf,.pdf" in home and "Choisir des photos, vidéos, sons ou PDF" in home
    send(c, "Facture mars.pdf", pdf_bytes([GREEN, GREEN, GREEN]))
    (file_id, meta), = records(app).items()
    assert meta["status"] == "active" and meta["pdf_pages"] == 3

    visitor = app.test_client()
    page = visitor.get(f"/file/{file_id}").get_data(as_text=True)
    assert "Ouvrir le PDF" in page and "Télécharger le PDF" in page and "3 pages" in page
    assert f"/view/{file_id}?m=1" in page

    preview = visitor.get(f"/view/{file_id}?m=1")
    assert preview.status_code == 200 and preview.mimetype == "image/webp"
    raw = visitor.get(f"/view/{file_id}", headers={"Sec-Fetch-Dest": "document"})
    assert raw.status_code == 200 and raw.mimetype == "application/pdf"
    assert "default-src 'none'" in raw.headers["Content-Security-Policy"] and "script-src" not in raw.headers["Content-Security-Policy"]
    assert PdfReader(io.BytesIO(raw.data)).metadata in (None, {}) or not PdfReader(io.BytesIO(raw.data)).metadata.get("/Author")
    download = visitor.get(f"/download/{file_id}")
    assert download.status_code == 200 and "Facture" in download.headers["Content-Disposition"]
    assert download.headers["Content-Disposition"].startswith("attachment")

    admin = login(app.test_client())
    listing = admin.get("/admin").get_data(as_text=True)
    assert "📄 PDF · 3 p." in listing and f"/view/{file_id}?m=1" in listing


def test_guests_are_invited_to_create_an_account(make_app):
    app = no_guest_pass(make_app())
    c = app.test_client()
    home = c.get("/").get_data(as_text=True)
    assert "application/pdf" not in home
    send(c, "doc.pdf", pdf_bytes())
    assert records(app) == {}
    assert "Les documents PDF sont réservés aux comptes gratuits" in c.get("/").get_data(as_text=True)


def test_dangerous_or_locked_pdfs_are_refused(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    cases = [
        (pdf_bytes(js=True), "script (JavaScript)"),
        (pdf_bytes(attachment=True), "fichier caché en pièce jointe"),
        (pdf_bytes(launch=True), "action automatique"),
        (pdf_bytes(password="secret"), "protégé par un mot de passe"),
        (pdf_bytes([GREEN] * 51), "51 pages : 50 au plus"),
        (b"<html><script>alert(1)</script></html>", "pas une vraie photo"),
    ]
    for data, message in cases:
        send(c, "doc.pdf", data)
        assert records(app) == {}, message
        assert message in c.get("/").get_data(as_text=True)
    import os
    assert not [n for n in os.listdir(app.config["UPLOAD_FOLDER"]) if n.endswith(".pdf")]


def test_every_page_goes_through_the_filter(make_app, mails):
    app = make_app(MODERATION_PENDING_IMAGES=True)
    c = member(app.test_client(), mails)
    send(c, "ok.pdf", pdf_bytes([GREEN, GREEN]))
    (ok_id, meta), = records(app).items()
    assert meta["status"] == "active" and meta["moderation_decision"] == "approved"

    send(c, "doute.pdf", pdf_bytes([GREEN, ORANGE, GREEN]))        # page 2 douteuse : l'admin décide
    meta = next(m for i, m in records(app).items() if i != ok_id)
    assert meta["status"] == "pending" and meta["moderation_decision"] == "manual_review"
    assert meta["moderation_page"] == 2
    pending_id = next(i for i in records(app) if i != ok_id)
    assert app.test_client().get(f"/view/{pending_id}").status_code == 404     # privé en attendant
    admin = login(app.test_client())
    listing = admin.get("/admin").get_data(as_text=True)
    assert "regarde la page 2" in listing and "(page 2)" in listing
    preview = admin.get(f"/admin/review/{pending_id}?m=1")
    assert preview.status_code == 200 and preview.mimetype == "image/webp"
    whole = admin.get(f"/admin/review/{pending_id}")
    assert whole.status_code == 200 and whole.mimetype == "application/pdf"


def test_member_can_replace_a_file_with_a_pdf(make_app, mails):
    app = make_app()
    c = member(app.test_client(), mails)
    buf = io.BytesIO()
    Image.new("RGB", (40, 40), GREEN).save(buf, "PNG")
    send(c, "photo.png", buf.getvalue())
    (file_id, _meta), = records(app).items()
    resp = c.post(f"/remplacer/{file_id}", data={"csrf_token": csrf(c), "file": (io.BytesIO(pdf_bytes([GREEN] * 2)), "plan.pdf")},
                  content_type="multipart/form-data")
    resp.close()
    meta = records(app)[file_id]
    assert meta["server_name"].endswith(".pdf") and meta["pdf_pages"] == 2 and meta["status"] == "active"
    assert "Ouvrir le PDF" in app.test_client().get(f"/file/{file_id}").get_data(as_text=True)


def test_admin_can_test_a_pdf_with_the_filter(make_app, mails):
    app = make_app(MODERATION_PENDING_IMAGES=True)
    c = member(app.test_client(), mails)
    send(c, "doc.pdf", pdf_bytes([GREEN, RED]))
    (file_id, _meta), = records(app).items()
    admin = login(app.test_client())
    page = admin.post("/admin/nudenet/test", data={"csrf_token": csrf(admin, "/admin/thumbnails"),
                                                   "file_id": file_id}).get_data(as_text=True)
    assert "Fichier du site testé" in page and "doc.pdf" in page
    assert "Supprimée" in page and "Mise de côté (douteuse)" in page   # invité : supprimée ; membre : à vérifier
