"""Documents PDF (réservés aux comptes et à l'admin).

À l'envoi : vraie signature PDF, pas de mot de passe, 50 pages au plus, et rien de dangereux dedans
(script JavaScript, pièce jointe cachée, action qui lance un programme ou envoie un formulaire…) : sinon
le PDF est refusé. Le nom de l'auteur, le logiciel et les autres informations cachées sont retirés, comme le
GPS des photos. La 1re page sert d'aperçu (page de partage, miniature) ; chaque page passe ensuite au filtre
comme une photo (voir nsfw_service).

pypdfium2 (rendu des pages) et pypdf (lecture de la structure) sont importés seulement quand il le faut :
s'ils manquent, les PDF ne sont simplement pas proposés.
"""
import logging
import os
import tempfile

_log = logging.getLogger(__name__)

MAX_PAGES = 50
MAX_OBJECTS = 200_000          # au-delà, structure anormale : refusé
PREVIEW_SIDE = 1280            # aperçu de la 1re page (page de partage)
ANALYSIS_SIDE = 1600           # rendu d'une page pour le filtre
PDF_EXTENSION = ".pdf"

SCRIPT = "ce PDF contient un script (JavaScript) : refusé par sécurité"
ATTACHMENT = "ce PDF contient un fichier caché en pièce jointe : refusé par sécurité"
ACTION = "ce PDF lance une action automatique (programme, envoi de formulaire…) : refusé par sécurité"
PASSWORD = "ce PDF est protégé par un mot de passe : retirez-le avant de l'envoyer"
UNREADABLE = "ce PDF est illisible ou abîmé"
COMPLEX = "ce PDF a une structure anormale : refusé par sécurité"

# Actions qui font plus qu'aller à une page ou ouvrir un lien web.
_BAD_ACTIONS = {"/JavaScript", "/Launch", "/SubmitForm", "/ImportData", "/GoToE", "/GoToR", "/Rendition",
                "/Movie", "/Sound", "/RichMediaExecute", "/SetOCGState"}
_BAD_ANNOTS = {"/FileAttachment", "/RichMedia", "/Screen", "/Movie", "/Sound", "/3D"}


class PdfRefused(ValueError):
    """PDF refusé : le message est affiché tel quel à la personne qui l'envoie."""


def available() -> bool:
    try:
        import pypdf  # noqa: F401
        import pypdfium2  # noqa: F401
        return True
    except Exception:
        return False


def is_pdf_bytes(head: bytes) -> bool:
    return (head or b"").startswith(b"%PDF-")


def is_pdf_name(name) -> bool:
    return os.path.splitext(str(name or "").lower())[1] == PDF_EXTENSION


def _open(path: str):
    import pypdfium2 as pdfium
    try:
        return pdfium.PdfDocument(path)
    except pdfium.PdfiumError as exc:
        raise PdfRefused(PASSWORD if "password" in str(exc).lower() else UNREADABLE) from exc


def _resolved(value):
    try:
        return value.get_object() if hasattr(value, "get_object") else value
    except Exception:
        return None


def _danger(path: str) -> str:
    """Message si le PDF contient quelque chose de dangereux, sinon "". Parcourt tous les objets atteignables."""
    from pypdf import PdfReader
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject, TextStringObject

    try:
        reader = PdfReader(path, strict=False)
        if reader.is_encrypted and not reader.decrypt(""):
            return PASSWORD
        stack = [reader.trailer]
    except Exception:
        return UNREADABLE
    seen, count = set(), 0
    while stack:
        obj = stack.pop()
        if isinstance(obj, IndirectObject):
            key = (obj.idnum, obj.generation)
            if key in seen:
                continue
            seen.add(key)
            try:
                obj = obj.get_object()
            except Exception:
                continue
        count += 1
        if count > MAX_OBJECTS:
            return COMPLEX
        if isinstance(obj, DictionaryObject):          # (un flux est aussi un dictionnaire : son contenu n'est pas lu)
            keys = set(obj.keys())
            if keys & {"/JS", "/JavaScript"}:
                return SCRIPT
            if keys & {"/EmbeddedFiles", "/EF"} or _resolved(obj.get("/Type")) == "/EmbeddedFile":
                return ATTACHMENT
            if "/XFA" in keys:
                return SCRIPT
            action = _resolved(obj.get("/S"))
            if isinstance(action, NameObject) and action in _BAD_ACTIONS:
                return SCRIPT if action == "/JavaScript" else ACTION
            subtype = _resolved(obj.get("/Subtype"))
            if isinstance(subtype, NameObject) and subtype in _BAD_ANNOTS and "/Rect" in keys:
                return ATTACHMENT if subtype == "/FileAttachment" else ACTION
            uri = _resolved(obj.get("/URI"))
            if isinstance(uri, (TextStringObject, str)) and str(uri).strip().lower().startswith(("javascript:", "file:")):
                return SCRIPT
            stack.extend(obj.values())
        elif isinstance(obj, ArrayObject):
            stack.extend(obj)
    return ""


def check(path: str) -> int:
    """Vérifie un PDF reçu. Renvoie son nombre de pages, ou lève PdfRefused (message pour l'utilisateur)."""
    with open(path, "rb") as handle:
        if not is_pdf_bytes(handle.read(8)):
            raise PdfRefused(UNREADABLE)
    doc = _open(path)
    try:
        pages = len(doc)
        if pages < 1:
            raise PdfRefused(UNREADABLE)
        if pages > MAX_PAGES:
            raise PdfRefused(f"ce PDF a {pages} pages : {MAX_PAGES} au plus")
        problem = _danger(path)
        if problem:
            raise PdfRefused(problem)
        try:
            render_page(doc, 0, 200)
        except Exception as exc:
            raise PdfRefused(UNREADABLE) from exc
        return pages
    finally:
        doc.close()


def strip_metadata(path: str) -> bool:
    """Retire l'auteur, le logiciel, les dates et les anciennes versions cachées du document.
    Ne casse jamais un envoi : si le PDF réécrit n'est pas identique page pour page, l'original est gardé."""
    from pypdf import PdfWriter

    tmp = ""
    try:
        doc = _open(path)
        try:
            pages = len(doc)
        finally:
            doc.close()
        writer = PdfWriter(clone_from=path)
        root = writer.root_object
        for key in ("/Metadata", "/PieceInfo"):
            if key in root:
                del root[key]
        writer.metadata = None
        fd, tmp = tempfile.mkstemp(prefix="pixshare_pdf_", suffix=".pdf", dir=os.path.dirname(path) or None)
        with os.fdopen(fd, "wb") as out:
            writer.write(out)
        check_doc = _open(tmp)
        try:
            same = len(check_doc) == pages
            render_page(check_doc, 0, 100)
        finally:
            check_doc.close()
        if not same:
            raise ValueError("pages différentes après réécriture")
        os.replace(tmp, path)
        tmp = ""
        return True
    except Exception:
        _log.warning("Informations du PDF non retirées (original gardé)", exc_info=True)
        return False
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass


def render_page(doc, index: int, side: int):
    """Page `index` en image PIL RGB sur fond blanc, côté le plus long = `side` pixels."""
    page = doc[index]
    try:
        width, height = page.get_size()
        scale = side / max(width, height, 1)
        return page.render(scale=scale).to_pil().convert("RGB")
    finally:
        page.close()


def page_has_images(doc, index: int) -> bool:
    import pypdfium2.raw as pdfium_c
    page = doc[index]
    try:
        return any(True for _ in page.get_objects(filter=[pdfium_c.FPDF_PAGEOBJ_IMAGE]))
    except Exception:
        return True                                    # dans le doute : analyse complète de la page
    finally:
        page.close()


def iter_pages(data: bytes, side: int = ANALYSIS_SIDE):
    """(numéro de page à partir de 1, image PIL, la page contient-elle des images ?) pour chaque page."""
    import pypdfium2 as pdfium
    try:
        doc = pdfium.PdfDocument(data)
    except pdfium.PdfiumError as exc:
        raise RuntimeError(f"PDF illisible: {exc}") from exc
    try:
        total = len(doc)
        if total > MAX_PAGES:
            raise RuntimeError("PDF trop long")
        for index in range(total):
            yield index + 1, render_page(doc, index, side), page_has_images(doc, index)
    finally:
        doc.close()


def make_previews(path: str, file_id: str) -> str:
    """Aperçu de la 1re page (version moyenne, WebP) et miniature JPEG. Renvoie le chemin de la miniature
    (relatif, comme pour les photos) ou "". Ne casse jamais un envoi."""
    from flask import current_app
    from .file_service import create_thumbnail, medium_path, remove_medium

    thumb = ""
    try:
        doc = _open(path)
        try:
            image = render_page(doc, 0, PREVIEW_SIDE)
        finally:
            doc.close()
        image.save(medium_path(file_id), "WEBP", quality=82, method=4)
        fd, tmp = tempfile.mkstemp(prefix="pixshare_pdf_", suffix=".png")
        os.close(fd)
        try:
            image.save(tmp, "PNG", compress_level=1)
            thumb = create_thumbnail(tmp, file_id)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
    except Exception:
        current_app.logger.warning("Aperçu du PDF non créé", exc_info=True)
        if not os.path.isfile(medium_path(file_id)):
            remove_medium(file_id)
    return thumb
