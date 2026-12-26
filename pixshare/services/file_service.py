import os
import secrets
import shutil
import time
from datetime import datetime, timedelta

from flask import current_app, g, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from PIL import Image, ImageOps

try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
    HEIF_ENABLED = True
except Exception:
    HEIF_ENABLED = False

from pixshare.storage import thumbnail_dir
from .auth_service import is_admin
from .json_services import load_db, save_db, load_views, save_views
from .time_service import parse_dt, utcnow
from .image_quality_service import (
    HEIF_AVAILABLE,
    can_enhance_extension,
    get_output_extension,
    output_extension,
    parse_strength,
    transform_image_bytes,
    _enhance_rgb,
)
from .image_metadata_service import strip_uploaded_image
from .settings_service import nsfw_class_label
from .settings_service import get_thumbnail_retention_hours, permanent_files_enabled, thumbnails_enabled
from .usage_tracking_service import build_usage_summary


class FileTooLargeError(ValueError):
    """Le fichier reçu dépasse la taille maximale autorisée."""


class FileContentError(ValueError):
    """Le contenu du fichier ne correspond pas à son extension (ex. une page web renommée en .png)."""


class PdfRefusedError(FileContentError):
    """PDF refusé (script, pièce jointe cachée, mot de passe, trop de pages…). Le message s'affiche tel quel."""

    def __init__(self, reason: str):
        self.reason = reason                       # « ce PDF contient un script… » (dans une liste)
        super().__init__(reason[:1].upper() + reason[1:] + ".")


CONTENT_ERROR_MESSAGE = "Ce fichier n'est pas une vraie photo, vidéo ou son : il a été refusé."

_HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis", b"mif2"}


def detect_media_kinds(head: bytes) -> set:
    """Types possibles d'après la signature (« nombre magique ») des premiers octets."""
    h = head or b""
    riff = h[:4] == b"RIFF" and len(h) >= 12
    if (h.startswith(b"\x89PNG\r\n\x1a\n") or h.startswith(b"\xff\xd8\xff") or h[:6] in (b"GIF87a", b"GIF89a")
            or (riff and h[8:12] == b"WEBP") or h.startswith(b"BM") or h[:4] in (b"II*\x00", b"MM\x00*")):
        return {"image"}
    if h[4:8] == b"ftyp":
        return {"image"} if h[8:12] in _HEIF_BRANDS else {"video", "audio"}
    if h[4:8] in (b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"):
        return {"video", "audio"}
    if h.startswith(b"\x1a\x45\xdf\xa3") or h.startswith(b"OggS"):
        return {"video", "audio"}
    if riff and h[8:12] == b"AVI ":
        return {"video"}
    if h.startswith(b"%PDF-"):
        return {"pdf"}
    if (riff and h[8:12] == b"WAVE") or h.startswith(b"fLaC") or h.startswith(b"ID3") or h.startswith(b"ADIF"):
        return {"audio"}
    if len(h) > 1 and h[0] == 0xFF and (h[1] & 0xE0) == 0xE0:     # trame MP3 / AAC
        return {"audio"}
    return set()


def content_matches_extension(head: bytes, ext: str) -> bool:
    """Une image doit être une vraie image, une vidéo une vraie vidéo, un son un vrai son.
    (Un PNG nommé .jpg par un téléphone passe ; une page web ou un .zip renommé en .png non.)"""
    ext = (ext or "").lower()
    family = ("image" if ext in IMAGE_EXTENSIONS or ext == ".avif" else
              "video" if ext in VIDEO_EXTENSIONS else
              "audio" if ext in AUDIO_EXTENSIONS else
              "pdf" if ext == PDF_EXTENSION else "")
    return bool(family) and family in detect_media_kinds(head)


def check_upload_content(file_storage, ext: str) -> None:
    """Lit les premiers octets sans consommer le fichier ; refuse un contenu déguisé."""
    stream = file_storage.stream
    pos = stream.tell()
    head = stream.read(32)
    stream.seek(pos)
    if not content_matches_extension(head, ext):
        raise FileContentError(CONTENT_ERROR_MESSAGE)


IMAGE_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".tif", ".tiff", ".heic", ".heif",
    ".bmp", ".jfif", ".jpe", ".apng",
}
VIDEO_EXTENSIONS = {".mp4", ".webm", ".avi", ".mov"}
# Sons : réservés aux membres (identifiables : la musique piratée est le principal risque).
# Le WMA n'est lu par aucun navigateur : pas accepté.
AUDIO_EXTENSIONS = {".mp3", ".m4a", ".aac", ".ogg", ".oga", ".opus", ".wav", ".flac"}
# Documents PDF : réservés aux comptes et à l'admin ; chaque page passe au filtre comme une photo.
PDF_EXTENSION = ".pdf"
PREVIEW_IMAGE_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".avif",
    ".jfif", ".jpe", ".apng",
}


def is_image_filename(filename) -> bool:
    """Vrai si le nom de fichier est une image affichable sur la page d'aperçu."""
    if not filename:
        return False
    name = str(filename).lower()
    return any(name.endswith(ext) for ext in PREVIEW_IMAGE_EXTENSIONS)


def is_video_filename(filename) -> bool:
    """Vrai si le nom de fichier est une vidéo lisible sur la page publique."""
    if not filename:
        return False
    return os.path.splitext(str(filename).lower())[1] in VIDEO_EXTENSIONS


def requires_image_moderation(extension_or_filename: str) -> bool:
    """Return True when a newly uploaded file must wait for image moderation."""
    value = (extension_or_filename or "").lower()
    extension = value if value.startswith(".") else os.path.splitext(value)[1].lower()
    if extension not in IMAGE_EXTENSIONS and extension != PDF_EXTENSION:
        return False
    # L'image n'attend que si NudeNet va vraiment l'analyser. Sinon (NudeNet
    # désactivé dans l'admin, ou pas installé), personne ne la validerait et
    # elle resterait bloquée pour toujours.
    from .nsfw_service import auto_moderation_enabled, nudenet_installed
    return auto_moderation_enabled() and nudenet_installed()


def initial_upload_status(extension_or_filename: str) -> str:
    return "pending" if requires_image_moderation(extension_or_filename) else "active"


def human_size(n: int) -> str:
    units = ["o", "Ko", "Mo", "Go", "To"]
    i = 0
    f = float(n)
    while f >= 1024 and i < len(units) - 1:
        f /= 1024.0
        i += 1
    return f"{f:.2f} {units[i]}" if i > 0 else f"{int(f)} {units[i]}"


def safe_ext(filename: str) -> str:
    _, ext = os.path.splitext(filename)
    ext = (ext or "").lower()
    if len(ext) > 12:
        return ""
    return ext


def is_image_extension(ext: str) -> bool:
    ext = (ext or "").lower()
    if ext in {".heic", ".heif"} and not HEIF_ENABLED:
        return False
    return ext in IMAGE_EXTENSIONS


def allowed_file(filename: str, member: bool = False, pdf: bool = False) -> bool:
    """Photos et vidéos pour tous ; les sons en plus pour les membres ; les PDF pour les comptes et l'admin."""
    ext = safe_ext(filename)
    if not ext:
        return False
    return (ext[1:] in current_app.config["ALLOWED_EXTENSIONS"] or (member and ext in AUDIO_EXTENSIONS)
            or (pdf and ext == PDF_EXTENSION))


def is_audio_filename(filename) -> bool:
    return bool(filename) and os.path.splitext(str(filename).lower())[1] in AUDIO_EXTENSIONS


def is_pdf_filename(filename) -> bool:
    return bool(filename) and os.path.splitext(str(filename).lower())[1] == PDF_EXTENSION


def pdf_allowed() -> bool:
    """Envoi de PDF : comptes et admin seulement (pas les visiteurs, même avec les options avancées)."""
    from .pdf_service import available
    return (bool(_account_id()) or is_admin()) and available()


def accepted_formats(member: bool = False, pdf: bool = False) -> str:
    names = sorted(current_app.config["ALLOWED_EXTENSIONS"])
    if member:
        names += sorted(e[1:] for e in AUDIO_EXTENSIONS)
    if pdf:
        names.append("pdf")
    return ", ".join(names)


def _check_pdf(path: str) -> int:
    """PDF reçu : vérifié (sinon effacé et refusé), puis débarrassé de ses informations cachées."""
    from . import pdf_service
    try:
        pages = pdf_service.check(path)
    except pdf_service.PdfRefused as exc:
        try:
            os.remove(path)
        except OSError:
            pass
        raise PdfRefusedError(str(exc)) from exc
    return pages


def generate_file_id() -> str:
    return secrets.token_urlsafe(8).replace("-", "").replace("_", "")


def get_guest_token() -> str:
    cookie_name = current_app.config.get("GUEST_COOKIE_NAME", "guest_token")
    tok = (request.cookies.get(cookie_name) or "").strip()

    if tok:
        session["guest_token"] = tok
        return tok

    tok = (session.get("guest_token") or "").strip()
    if not tok:
        tok = secrets.token_urlsafe(16)

    session["guest_token"] = tok
    g.guest_cookie_token = tok
    return tok


def get_existing_guest_token() -> str:
    cookie_name = current_app.config.get("GUEST_COOKIE_NAME", "guest_token")
    tok = (request.cookies.get(cookie_name) or session.get("guest_token") or "").strip()
    return tok


def attach_guest_cookie(response):
    tok = getattr(g, "guest_cookie_token", "")
    if not tok:
        return response

    response.set_cookie(
        current_app.config.get("GUEST_COOKIE_NAME", "guest_token"),
        tok,
        max_age=int(current_app.config.get("GUEST_COOKIE_MAX_AGE", 60 * 60 * 24 * 30)),
        httponly=True,
        secure=not bool(current_app.debug),
        samesite="Lax",
    )
    return response


def _account_id() -> str:
    try:
        from .account_service import current_account_id
        return current_account_id()
    except Exception:
        return ""


def _several_photos() -> bool:
    """Plusieurs photos dans l'envoi (plusieurs fichiers choisis, ou un .zip de photos) : le filtre et le
    recadrage choisis pour « une » photo ne sont pas appliqués (le profil d'envoi, lui, va sur toutes)."""
    try:
        from flask import g
        if g.get("zip_batch"):
            return True
    except RuntimeError:
        pass
    return len([f for f in request.files.getlist("file") if f and f.filename]) > 1


def _is_member() -> bool:
    """Amélioration et filtres : comptes, admin, ou visiteur avec un envoi « options avancées »."""
    try:
        from .guest_pass_service import features_unlocked
        return features_unlocked()
    except Exception:
        return False


def is_owner(meta: dict) -> bool:
    """Le visiteur a-t-il envoyé ce fichier ? Même navigateur, ou même compte (sur n'importe quel appareil)."""
    if not isinstance(meta, dict):
        return False
    owner = (meta.get("guest_token") or "").strip()
    if owner and owner == (get_existing_guest_token() or ""):
        return True
    account = (meta.get("account_id") or "").strip()
    return bool(account and account == _account_id())


def claim_device_files(account_id: str) -> int:
    """À la connexion : les fichiers envoyés depuis ce navigateur sans compte rejoignent le compte."""
    token = get_existing_guest_token()
    if not token or not account_id:
        return 0
    db = load_db()
    claimed = 0
    for meta in db.values():
        if (isinstance(meta, dict) and meta.get("guest_token") == token and not meta.get("account_id")
                and (meta.get("status") or "active").lower() in ("active", "pending")):
            meta["account_id"] = account_id
            claimed += 1
    if claimed:
        save_db(db)
        try:  # envoyés sans compte depuis ce navigateur : ils comptent aussi pour le compte
            from .account_service import count_uploads
            count_uploads(account_id, claimed)
        except Exception:
            current_app.logger.exception("Compteur d'envois du compte non mis à jour")
    return claimed


def get_or_create_visitor_token() -> tuple[str, bool]:
    token = (request.cookies.get(current_app.config["VISITOR_COOKIE_NAME"]) or "").strip()
    if token:
        return token, False
    return secrets.token_urlsafe(24), True


def forget_views(file_ids) -> int:
    """Efface le comptage des vues (identifiants de visiteurs) des photos qui n'existent plus. Renvoie le nombre de photos nettoyées."""
    ids = {str(i) for i in (file_ids or [])}
    data = load_views()
    if not ids or not isinstance(data, dict):
        return 0
    gone = [i for i in ids if i in data]
    for i in gone:
        data.pop(i, None)
    if gone:
        save_views(data)
    return len(gone)


def register_unique_view(file_id: str, visitor_token: str) -> bool:
    data = load_views()
    file_views = data.get(file_id, [])
    if not isinstance(file_views, list):
        file_views = []
    if visitor_token in file_views:
        return False
    file_views.append(visitor_token)
    data[file_id] = file_views
    save_views(data)
    return True


def get_thumbnail_abs_path(file_id: str) -> str:
    return os.path.join(thumbnail_dir(current_app), f"{file_id}.jpg")


def create_thumbnail(source_path: str, file_id: str) -> str:
    if not thumbnails_enabled():
        return ""

    thumb_abs = get_thumbnail_abs_path(file_id)
    os.makedirs(os.path.dirname(thumb_abs), exist_ok=True)

    with Image.open(source_path) as img:
        if img.mode not in {"RGB", "L"}:
            img = img.convert("RGB")
        elif img.mode == "L":
            img = img.convert("RGB")

        img.thumbnail((800, 800), Image.LANCZOS)
        img.save(thumb_abs, "JPEG", quality=82, optimize=True)

    return os.path.join(current_app.config["THUMBNAIL_FOLDER"], f"{file_id}.jpg")


def delete_thumbnail_file(thumb_path: str) -> bool:
    rel = (thumb_path or "").strip()
    if not rel:
        return False

    abs_path = os.path.join(os.path.dirname(current_app.root_path), rel)
    if not os.path.isfile(abs_path):
        return False

    try:
        os.remove(abs_path)
        return True
    except Exception:
        return False


def schedule_thumbnail_cleanup(meta: dict, when: datetime | None = None) -> dict:
    if not thumbnails_enabled():
        if meta.get("thumb_path"):
            delete_thumbnail_file(meta.get("thumb_path", ""))
        meta["thumb_path"] = ""
        meta["thumb_delete_at"] = ""
        return meta

    retention_hours = get_thumbnail_retention_hours()

    if not meta.get("thumb_path"):
        meta["thumb_delete_at"] = ""
        return meta

    if retention_hours <= 0:
        delete_thumbnail_file(meta.get("thumb_path", ""))
        meta["thumb_path"] = ""
        meta["thumb_delete_at"] = ""
        return meta

    base_dt = when or utcnow()
    meta["thumb_delete_at"] = (base_dt + timedelta(hours=retention_hours)).isoformat(timespec="seconds")
    return meta


def get_expected_thumb_delete_at(meta: dict) -> str:
    thumb_path = (meta.get("thumb_path") or "").strip()
    if not thumb_path:
        return ""

    thumb_delete_at = (meta.get("thumb_delete_at") or "").strip()
    if thumb_delete_at:
        return thumb_delete_at

    if not thumbnails_enabled() or get_thumbnail_retention_hours() <= 0:
        return ""

    status = (meta.get("status") or "active").lower()

    if status == "active":
        if meta.get("permanent") or not meta.get("expires_at"):
            return ""
        try:
            base_dt = parse_dt(meta.get("expires_at", ""))
        except Exception:
            return ""
        return (base_dt + timedelta(hours=get_thumbnail_retention_hours())).isoformat(timespec="seconds")

    deleted_at = (meta.get("deleted_at") or "").strip()
    if deleted_at:
        try:
            base_dt = parse_dt(deleted_at)
        except Exception:
            return ""
        return (base_dt + timedelta(hours=get_thumbnail_retention_hours())).isoformat(timespec="seconds")

    return ""


def purge_expired_thumbnails(db: dict | None = None) -> tuple[dict, bool]:
    db = db if db is not None else load_db()
    now = utcnow()
    changed = False
    to_remove = []

    for file_id, meta in db.items():
        thumb_delete_at = (meta.get("thumb_delete_at") or "").strip()
        if thumb_delete_at:
            delete_at = parse_dt(thumb_delete_at)
            if delete_at <= now:
                if delete_thumbnail_file(meta.get("thumb_path", "")):
                    changed = True
                meta["thumb_path"] = ""
                meta["thumb_delete_at"] = ""
                db[file_id] = meta
                changed = True

        status = (meta.get("status") or "active").lower()
        if status == "active":
            # Évite un appel disque par fichier actif à chaque requête.
            continue

        public_path = os.path.join(
            current_app.config["UPLOAD_FOLDER"],
            os.path.basename(meta.get("server_name", ""))
        )
        if not os.path.isfile(public_path) and not meta.get("thumb_path"):
            to_remove.append(file_id)

    for file_id in to_remove:
        db.pop(file_id, None)
        changed = True
    if to_remove:
        try:  # les compteurs d'accès et le comptage des vues disparaissent avec la photo
            from .usage_tracking_service import forget_files
            forget_files(to_remove)
            forget_views(to_remove)
        except Exception:
            pass

    return db, changed


def cleanup_expired() -> int:
    db = load_db()
    now = utcnow()
    removed_public_files = 0
    changed = False

    for file_id, meta in list(db.items()):
        status = (meta.get("status") or "active").lower()
        if status not in {"active", "pending"}:
            continue
        if meta.get("permanent") or not meta.get("expires_at"):
            # Les fichiers permanents n'existent plus : les anciens expirent dans 7 jours.
            meta["permanent"] = False
            meta["expires_at"] = (now + timedelta(days=7)).isoformat(timespec="seconds")
            db[file_id] = meta
            changed = True
            continue

        if status == "pending":
            # En vérification : le délai est en pause (il démarre à la publication).
            # Une image jamais vérifiée finit quand même par être effacée au bout de 30 jours.
            waiting_since = parse_dt(meta.get("moderation_requested_at") or meta.get("uploaded_at") or "")
            if waiting_since.year < 2000 or now - waiting_since < timedelta(days=PENDING_MAX_DAYS):
                continue
        else:
            exp = parse_dt(meta.get("expires_at", ""))
            if exp > now:
                continue

        server_name = os.path.basename(meta.get("server_name", ""))
        path = os.path.join(current_app.config["UPLOAD_FOLDER"], server_name)

        try:
            if server_name and os.path.isfile(path):
                os.remove(path)
                removed_public_files += 1
        except Exception:
            pass

        remove_medium(file_id)
        remove_source(file_id)
        meta["status"] = "expired"
        meta["deleted_at"] = now.isoformat(timespec="seconds")
        meta["delete_reason"] = "expired"
        schedule_thumbnail_cleanup(meta, now)
        db[file_id] = meta
        changed = True

    db, thumbs_changed = purge_expired_thumbnails(db)
    changed = changed or thumbs_changed

    if changed:
        save_db(db)

    return removed_public_files


_last_cleanup = 0.0


PENDING_MAX_DAYS = 30


def cleanup_expired_soon(interval: float = 60.0) -> int:
    """Nettoyage des fichiers expirés au plus une fois par minute (par worker) au lieu d'à chaque image."""
    global _last_cleanup
    now = time.monotonic()
    if now - _last_cleanup < interval:
        return 0
    _last_cleanup = now
    removed = cleanup_expired()
    try:
        removed += cleanup_inactive()
    except Exception:
        current_app.logger.exception("Nettoyage des fichiers sans vue non fait")
    try:  # CGU changées : un mail à chaque membre, une seule fois (rien pour les visiteurs)
        from .cgu_notice_service import send_pending
        send_pending()
    except Exception:
        current_app.logger.exception("Mails des nouvelles CGU non envoyés")
    try:  # comptes inutilisés depuis 6 mois : prévenus 1 mois avant puis chaque semaine, puis fermés
        from .account_inactivity_service import run as close_idle_accounts
        close_idle_accounts()
    except Exception:
        current_app.logger.exception("Vérification des comptes inutilisés non faite")
    return removed


# ---------- fichiers que personne ne regarde ----------
INACTIVE_DAYS = 30            # aucune vraie vue pendant 30 jours : le fichier est supprimé, même avant sa fin
INACTIVE_WARN_DAYS = 5        # les comptes sont prévenus par mail 5 jours avant
_INACTIVE_EVERY = 3600.0      # vérification au plus une fois par heure (par worker)
_last_inactive_check = 0.0
_BOT_CATEGORIES = {"preview_bot", "search_bot", "crawler", "ai_crawler", "unknown_bot"}


def _inactive_rule_since():
    """Date de mise en place de la règle : avant elle, aucun fichier n'est compté comme « sans vue »
    (pas de suppression en masse le jour de la mise à jour)."""
    from .json_services import _json_lock, _json_path, _read_json_file, _write_json_file
    path = _json_path("inactive_rule.json")
    data = _read_json_file(path, {})
    since = parse_dt(str((data or {}).get("since") or "")) if isinstance(data, dict) else None
    if not since or since.year < 2000:
        since = utcnow()
        with _json_lock:
            _write_json_file(path, {"since": since.isoformat(timespec="seconds")})
    return since


def last_real_activity(file_id: str, meta: dict, usage: dict | None = None):
    """Dernière vraie vue (page de l'image, image affichée ailleurs, téléchargement ; pas les robots ni les
    aperçus de liens). À défaut : la mise en ligne, la publication après vérification ou le remplacement."""
    from .usage_tracking_service import load_usage
    usage = load_usage() if usage is None else usage
    moments = [parse_dt(str(meta.get(key) or "")) for key in ("uploaded_at", "moderated_at", "replaced_at")]
    record = usage.get(file_id) if isinstance(usage, dict) else None
    for ev in (record or {}).get("events") or []:
        if isinstance(ev, dict) and ev.get("source_category") not in _BOT_CATEGORIES:
            moments.append(parse_dt(str(ev.get("at") or "")))
    return max(moments)


def cleanup_inactive(force: bool = False) -> int:
    """Supprime les fichiers en ligne que personne n'a vus depuis INACTIVE_DAYS jours ;
    prévient les comptes par mail INACTIVE_WARN_DAYS jours avant (un mail par compte)."""
    global _last_inactive_check
    if not force and time.monotonic() - _last_inactive_check < _INACTIVE_EVERY:
        return 0
    _last_inactive_check = time.monotonic()
    from .usage_tracking_service import load_usage
    usage, now, db, since = load_usage(), utcnow(), load_db(), _inactive_rule_since()
    to_delete, to_warn = [], {}
    for file_id, meta in db.items():
        if not isinstance(meta, dict) or (meta.get("status") or "active").lower() != "active":
            continue
        last = max(last_real_activity(file_id, meta, usage), since)
        idle = now - last
        if not meta.get("account_id"):
            if idle >= timedelta(days=INACTIVE_DAYS):
                to_delete.append(file_id)
            continue
        # Compte : jamais supprimé sans un mail parti au moins INACTIVE_WARN_DAYS jours avant (sinon il reste).
        warned = meta.get("inactive_warned_for") == last.isoformat(timespec="seconds")
        warned_at = parse_dt(str(meta.get("inactive_warned_at") or ""))
        if warned and idle >= timedelta(days=INACTIVE_DAYS) and now - warned_at >= timedelta(days=INACTIVE_WARN_DAYS):
            to_delete.append(file_id)
        elif not warned and idle >= timedelta(days=INACTIVE_DAYS - INACTIVE_WARN_DAYS):
            to_warn.setdefault(meta["account_id"], []).append((file_id, last))
    removed = sum(1 for file_id in to_delete if delete_by_id(file_id, reason="inactive"))
    if to_warn:
        _warn_inactive(to_warn)
    return removed


def _warn_inactive(to_warn: dict) -> None:
    """Un mail par compte : ces fichiers seront supprimés s'ils ne sont toujours vus par personne."""
    from .account_service import _send, get_account
    try:
        my_files = url_for("account.page", _external=True)
    except Exception:
        return                                          # pas de requête en cours : on réessaiera plus tard
    db = load_db()
    for account_id, items in to_warn.items():
        rec = get_account(account_id)
        if not rec or not rec.get("email"):
            continue
        lines = []
        for file_id, last in items:
            meta = db.get(file_id) or {}
            name = meta.get("original_name") or file_id
            lines.append(f"• {name} : {url_for('public.public_file', file_id=file_id, _external=True)}")
        text = ("Bonjour,\n\n"
                f"{'Ce fichier n’a' if len(items) == 1 else 'Ces fichiers n’ont'} été vu{'' if len(items) == 1 else 's'} par personne "
                f"depuis {INACTIVE_DAYS - INACTIVE_WARN_DAYS} jours :\n\n" + "\n".join(lines) + "\n\n"
                f"Sans aucune vue d'ici {INACTIVE_WARN_DAYS} jours, {'il sera supprimé' if len(items) == 1 else 'ils seront supprimés'} "
                "automatiquement. Pour en garder un, il suffit de l'ouvrir ou de l'afficher là où vous l'avez partagé.")
        if _send(rec, "PixShare : fichiers bientôt supprimés faute de vues", text, "Voir mes fichiers", my_files):
            for file_id, last in items:
                if file_id in db:
                    db[file_id]["inactive_warned_for"] = last.isoformat(timespec="seconds")
                    db[file_id]["inactive_warned_at"] = utcnow().isoformat(timespec="seconds")
    save_db(db)


def is_expired(meta: dict) -> bool:
    if meta.get("permanent") or not meta.get("expires_at"):
        return False
    try:
        return parse_dt(meta.get("expires_at", "")) <= utcnow()
    except Exception:
        return False


# Version « moyenne » (WebP, 1280 px max) affichée sur la page de l'image, comme ImgBB.
MEDIUM_MAX = 1280
MEDIUM_EXTENSIONS = {".jpg", ".jpeg", ".jfif", ".jpe", ".png", ".webp", ".bmp", ".tif", ".tiff", ".heic", ".heif"}


def medium_path(file_id: str) -> str:
    return os.path.join(current_app.config["UPLOAD_FOLDER"], f"{os.path.basename(file_id)}_m.webp")


def remove_medium(file_id: str) -> None:
    try:
        os.remove(medium_path(file_id))
    except OSError:
        pass


# ------------------------------------------------------------------ photo d'origine (filtre modifiable)
# Quand un membre applique un filtre à une image déjà envoyée, on garde à part la photo d'avant (déjà
# vérifiée, sans métadonnées) pour pouvoir changer de filtre ou revenir à « Normal ». Elle n'est jamais
# publique et disparaît avec l'image (suppression, expiration, remplacement, retour à Normal).

def source_dir() -> str:
    return os.path.join(current_app.config["UPLOAD_FOLDER"], "_sources")


def find_source(file_id: str) -> str:
    """Chemin de la photo d'origine gardée pour ce fichier, ou "" s'il n'y en a pas."""
    folder = source_dir()
    stem = os.path.basename(file_id)
    try:
        for name in os.listdir(folder):
            if os.path.splitext(name)[0] == stem:
                return os.path.join(folder, name)
    except OSError:
        pass
    return ""


def remove_source(file_id: str) -> None:
    path = find_source(file_id)
    if path:
        try:
            os.remove(path)
        except OSError:
            pass


def create_medium(src: str, file_id: str) -> str:
    """Crée la version moyenne si elle est vraiment plus légère. Ne casse jamais un envoi."""
    if os.path.splitext(src)[1].lower() not in MEDIUM_EXTENSIONS:
        return ""
    out = medium_path(file_id)
    try:
        size = os.path.getsize(src)
        with Image.open(src) as im:
            w, h = im.size
            if getattr(im, "is_animated", False) or w * h > 40_000_000:
                return ""
            if max(w, h) <= MEDIUM_MAX and size <= 400_000:
                return ""
            if im.format == "JPEG":
                im.draft("RGB", (MEDIUM_MAX, MEDIUM_MAX))
            pic = ImageOps.exif_transpose(im)
            alpha = pic.mode in ("RGBA", "LA", "PA") or (pic.mode == "P" and "transparency" in pic.info)
            pic = pic.convert("RGBA" if alpha else "RGB")
            pic.thumbnail((MEDIUM_MAX, MEDIUM_MAX), Image.LANCZOS)
            pic.save(out, "WEBP", quality=82, method=4)
        if os.path.getsize(out) >= size:
            remove_medium(file_id)
            return ""
        return out
    except Exception:
        remove_medium(file_id)
        return ""


def file_meta(file_id: str, db: dict | None = None):
    """``db`` : base déjà chargée (et déjà nettoyée) par l'appelant. Sans cela,
    chaque appel relisait tout le fichier JSON et relançait le nettoyage, ce qui
    rendait les listes admin quadratiques."""
    if db is None:
        cleanup_expired()
        db = load_db()

    if not file_id:
        return None

    meta = db.get(file_id)
    if not meta:
        return None

    server_name = os.path.basename(meta.get("server_name", ""))
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], server_name) if server_name else ""
    status = (meta.get("status") or "active").lower()
    public_exists = bool(server_name and os.path.isfile(path))
    ext = os.path.splitext(server_name)[1].lower()

    thumb_rel = (meta.get("thumb_path") or "").strip()
    thumb_exists = False
    if thumb_rel:
        thumb_abs = os.path.join(os.path.dirname(current_app.root_path), thumb_rel)
        thumb_exists = os.path.isfile(thumb_abs)

    if not public_exists and not thumb_exists:
        return None

    is_public = status == "active"
    previewable = is_public and public_exists and ext in IMAGE_EXTENSIONS.union(VIDEO_EXTENSIONS, AUDIO_EXTENSIONS, {PDF_EXTENSION})
    is_pdf = ext == PDF_EXTENSION
    pdf_preview = is_pdf and public_exists and os.path.isfile(medium_path(file_id))
    permanent = bool(meta.get("permanent")) or (not meta.get("expires_at"))
    remaining_h = ""

    if status == "active":
        if permanent:
            remaining_h = "∞"
        else:
            exp = parse_dt(meta.get("expires_at", ""))
            remaining_s = max(0, int((exp - utcnow()).total_seconds()))
            remaining_min = remaining_s // 60
            remaining_sec = remaining_s % 60
            remaining_h = f"{remaining_min:02d}:{remaining_sec:02d}"

    size_h = human_size(os.stat(path).st_size) if public_exists else "—"
    from zoneinfo import ZoneInfo
    paris = ZoneInfo("Europe/Paris")
    if public_exists:  # heure de Paris, au format français (le serveur est en UTC)
        mtime_h = datetime.fromtimestamp(os.stat(path).st_mtime, paris).strftime("%d/%m/%Y à %H:%M")
    else:
        mtime_h = meta.get("deleted_at") or meta.get("uploaded_at", "")
        try:
            mtime_h = parse_dt(mtime_h).astimezone(paris).strftime("%d/%m/%Y à %H:%M")
        except Exception:
            pass

    return {
        "id": file_id,
        "original": meta.get("original_name", "unknown"),
        "server": server_name,
        "uploaded_at": meta.get("uploaded_at", ""),
        "expires_at": meta.get("expires_at", ""),
        "remaining_h": remaining_h,
        "permanent": permanent,
        "ip": meta.get("ip", ""),
        "size_h": size_h,
        "mtime_h": mtime_h,
        "download_url": url_for("public.download", file_id=file_id, _external=True) if is_public and public_exists else "",
        "public_url": url_for("public.public_file", file_id=file_id, _external=True) if is_public and public_exists else "",
        "raw_url": url_for("public.view_file", file_id=file_id, _external=True) if is_public and public_exists else "",
        "previewable": previewable,
        "is_image": previewable and ext in IMAGE_EXTENSIONS,
        "is_pdf": is_pdf,
        "pdf_pages": int(meta.get("pdf_pages") or 0),
        "moderation_page": int(meta.get("moderation_page") or 0),
        "pdf_preview_url": (url_for("public.view_file", file_id=file_id, m=1, _external=True)
                            if pdf_preview and is_public else ""),
        "views": int(meta.get("views", 0) or 0),
        "view_limit_enabled": bool(meta.get("view_limit_enabled", False)),
        "max_views": int(meta.get("max_views", 0) or 0),
        "views_remaining": (max(0, int(meta.get("max_views", 0) or 0) - int(meta.get("views", 0) or 0)) if meta.get("view_limit_enabled") else None),
        "status": status,
        "moderation_decision": str(meta.get("moderation_decision") or ""),
        "moderation_score": meta.get("moderation_score"),
        "moderation_label": str(meta.get("moderation_label") or ""),
        "moderation_label_fr": nsfw_class_label(meta.get("moderation_label")),
        "reports_count": len(meta.get("reports") or []),
        "reports_summary": _reports_summary(meta),
        "protected": bool(meta.get("password_hash")),
        "review_url": (
            url_for("admin.admin_review_preview", file_id=file_id)
            if status == "pending" and public_exists and (ext in IMAGE_EXTENSIONS or is_pdf)
            else ""
        ),
        "review_image_url": (  # PDF en attente : l'image de la 1re page (le lien ouvre le PDF)
            url_for("admin.admin_review_preview", file_id=file_id, m=1)
            if status == "pending" and pdf_preview else ""
        ),
        "deleted_at": meta.get("deleted_at", ""),
        "delete_reason": meta.get("delete_reason", ""),
        "status_before_delete": meta.get("status_before_delete", ""),
        "late_check": meta.get("late_check", ""),
        "late_check_label": meta.get("late_check_label", ""),
        "late_check_score": meta.get("late_check_score"),
        "thumb_url": url_for("admin.admin_thumbnail", file_id=file_id, _external=False) if thumb_exists else "",
        "has_public_file": public_exists,
        "account_id": meta.get("account_id", ""),
        "owner_preview_url": (
            url_for("account.owner_preview", file_id=file_id, v=meta.get("replace_count") or None)
            if status in ("active", "pending") and public_exists and (ext in IMAGE_EXTENSIONS or pdf_preview)
            else ""
        ),
        "replaced_at": meta.get("replaced_at", ""),
        "can_filter": bool(status == "active" and public_exists and ext in IMAGE_EXTENSIONS
                           and can_enhance_extension(ext)),
        "photo_filter": str(meta.get("photo_filter") or ""),
        "photo_filter_strength": int(meta.get("photo_filter_strength") or 100),
        "has_source": bool(meta.get("photo_filter")) and bool(find_source(file_id)),
        "has_thumb": thumb_exists,
        "thumb_delete_at": get_expected_thumb_delete_at(meta),
        "usage": build_usage_summary(file_id),
    }


def list_all_files(include_thumbnails: bool = True):
    cleanup_expired()
    db = load_db()
    items = []

    for file_id in db.keys():
        fm = file_meta(file_id, db=db)
        if not fm:
            continue
        fm["thumb_link"] = fm.get("thumb_url") or ""   # bouton « Miniature » de la page Fichiers (admin)
        if not include_thumbnails:
            fm["thumb_url"] = ""
        items.append(fm)

    items.sort(key=lambda x: (x.get("uploaded_at", ""), x.get("mtime_h", "")), reverse=True)
    return items


# Ordre des pages Fichiers et Miniatures de l'admin : (groupe, titre affiché au-dessus du groupe)
ADMIN_GROUPS = {0: "⚠️ À vérifier", 1: "🚩 Signalés, encore en ligne", 2: "✅ En ligne", 3: "Expirés ou supprimés"}


def admin_order(items: list) -> list:
    """À vérifier, puis signalés, puis en ligne, puis expirés ou supprimés ; dans chaque groupe, les plus
    récents d'abord. Chaque fichier reçoit son groupe (« admin_group ») pour les titres de la page."""
    def group(f):
        status = (f.get("status") or "").lower()
        if status == "pending" and f.get("moderation_decision") == "manual_review":
            return 0
        if status == "active" and f.get("reports_count"):
            return 1
        return 2 if status in ("active", "pending") else 3
    for f in items:
        f["admin_group"] = group(f)
    items.sort(key=lambda f: (f.get("uploaded_at") or "", f.get("mtime_h") or ""), reverse=True)
    items.sort(key=lambda f: f["admin_group"])        # tri stable : les plus récents restent devant dans chaque groupe
    return items


def list_all_thumbnails():
    cleanup_expired()
    items = []

    for item in list_all_files(include_thumbnails=True):
        if item.get("has_thumb") and item.get("thumb_url"):
            items.append(item)

    items.sort(key=lambda x: (x.get("uploaded_at", ""), x.get("mtime_h", "")), reverse=True)
    return items


def list_guest_files():
    """Fichiers du visiteur : ceux de ce navigateur, plus ceux de son compte (tous appareils)."""
    cleanup_expired()
    db = load_db()
    guest_token = get_guest_token()
    account_id = _account_id()
    items = []

    for file_id, meta in db.items():
        if meta.get("guest_token") != guest_token and not (account_id and meta.get("account_id") == account_id):
            continue

        fm = file_meta(file_id, db=db)
        if fm and fm.get("status") in {"active", "pending"}:
            items.append(fm)

    items.sort(key=lambda x: x.get("mtime_h", ""), reverse=True)
    return items


def list_removed_files():
    """Fichiers retirés par la modération ces derniers jours : on garde une trace dans « Mes fichiers »,
    pour que la personne sache pourquoi (et, pour un membre, puisse la remplacer en gardant le lien)."""
    from .moderation_service import REMOVED_VISIBLE_DAYS, is_moderation_removal, removal_cause
    db = load_db()
    guest_token = get_guest_token()
    account_id = _account_id()
    now = utcnow()
    items = []
    for file_id, meta in db.items():
        if not isinstance(meta, dict) or not is_moderation_removal(meta):
            continue
        if meta.get("guest_token") != guest_token and not (account_id and meta.get("account_id") == account_id):
            continue
        try:
            if now - parse_dt(meta.get("deleted_at") or "") > timedelta(days=REMOVED_VISIBLE_DAYS):
                continue
        except Exception:
            continue
        items.append({"id": file_id, "original_name": meta.get("original_name") or "photo",
                      "cause": removal_cause(meta), "deleted_at": meta.get("deleted_at") or "",
                      "replaceable": can_replace_removed(meta, account_id)})
    return sorted(items, key=lambda m: m["deleted_at"], reverse=True)


def can_replace_removed(meta: dict, account_id: str | None) -> bool:
    """Un membre peut remplacer une image retirée par la modération (même lien), tant qu'elle n'a pas expiré."""
    from .moderation_service import REMOVED_VISIBLE_DAYS, is_moderation_removal
    if not account_id or meta.get("account_id") != account_id or not is_moderation_removal(meta):
        return False
    now = utcnow()
    try:
        if now - parse_dt(meta.get("deleted_at") or "") > timedelta(days=REMOVED_VISIBLE_DAYS):
            return False
        if meta.get("expires_at") and parse_dt(meta["expires_at"]) <= now:
            return False
    except Exception:
        return False
    return True


def can_keep_uploads() -> bool:
    if not permanent_files_enabled():
        return False

    return current_app.config["PERMANENT_UPLOADS_ENABLED"] and (
        not current_app.config["PERMANENT_UPLOADS_ADMIN_ONLY"] or is_admin()
    )


def _convert_heic_to_jpeg(dest: str, server_name: str, ext: str, original_name: str, metadata: str = "retirer"):
    """Photo iPhone (HEIC/HEIF) -> JPEG : lisible dans tous les navigateurs, et nettoyable (GPS, appareil).
    metadata « garder » / « sans_gps » (profil d'envoi) : les informations passent dans le JPEG.

    En cas d'échec, le fichier d'origine est gardé tel quel.
    """
    if ext not in {".heic", ".heif"} or not HEIF_AVAILABLE:
        return server_name, dest, ext, original_name
    new_server = os.path.splitext(server_name)[0] + ".jpg"
    new_dest = os.path.join(os.path.dirname(dest), new_server)
    if os.path.exists(new_dest):
        return server_name, dest, ext, original_name
    try:
        with Image.open(dest) as im:
            icc = im.info.get("icc_profile")
            turned = ImageOps.exif_transpose(im)
            exif_bytes = None
            if metadata in ("garder", "sans_gps"):
                try:
                    exif = turned.getexif()
                    if metadata == "sans_gps" and 0x8825 in exif:
                        del exif[0x8825]
                    exif_bytes = exif.tobytes() if len(exif) else None
                except Exception:
                    exif_bytes = None
            picture = turned.convert("RGB")
        options = {"quality": 92, "optimize": True}
        if icc:
            options["icc_profile"] = icc
        if exif_bytes:
            options["exif"] = exif_bytes
        picture.save(new_dest, "JPEG", **options)
        os.remove(dest)
        return new_server, new_dest, ".jpg", os.path.splitext(original_name)[0] + ".jpg"
    except Exception:
        try:
            os.remove(new_dest)
        except OSError:
            pass
        return server_name, dest, ext, original_name


def _reports_summary(meta: dict) -> str:
    from .report_service import reasons_summary
    return reasons_summary(meta)


def _check_banned(dest: str, client_ip: str = ""):
    """Image déjà refusée ? Identique : on l'efface et on refuse l'envoi. Ressemblante : revue manuelle."""
    if not (is_image_extension(os.path.splitext(dest)[1].lower()) or dest.lower().endswith(PDF_EXTENSION)):
        return None
    from .image_ban_service import BannedImageError, check_file
    result = check_file(dest, member=bool(_account_id()))   # membre : les refus « invités seulement » ne comptent pas
    if result and result[0] == "exact":
        try:
            os.remove(dest)
        except OSError:
            pass
        if not is_admin():
            try:  # renvoyer une image interdite compte comme une image rejetée (récidive)
                from .abuse_service import record_rejection
                record_rejection(client_ip)
            except Exception:
                pass
        raise BannedImageError("image déjà refusée")
    return result


def _prepare_file_destination(original_name: str) -> tuple[str, str, str, str]:
    ext = safe_ext(original_name)

    file_id = generate_file_id()
    server_name = f"{file_id}{ext}"
    dest = os.path.join(current_app.config["UPLOAD_FOLDER"], server_name)

    while os.path.exists(dest):
        file_id = generate_file_id()
        server_name = f"{file_id}{ext}"
        dest = os.path.join(current_app.config["UPLOAD_FOLDER"], server_name)

    return file_id, server_name, dest, ext


def _resolve_web_lifetime(keep_requested: bool) -> tuple[int | None, bool]:
    allow_keep = can_keep_uploads()
    if keep_requested and allow_keep:
        return None, True

    try:
        lifetime = int(request.form.get("lifetime", current_app.config["DEFAULT_LIFETIME_MIN"]))
    except ValueError:
        lifetime = current_app.config["DEFAULT_LIFETIME_MIN"]

    from .settings_service import get_max_lifetime
    lifetime = max(1, min(lifetime, get_max_lifetime()))
    return lifetime, False




def _normalize_view_limit(view_limit_enabled: bool = False, max_views: int | None = None) -> tuple[bool, int | None]:
    if not view_limit_enabled:
        return False, None

    try:
        clean_max_views = int(max_views or 20)
    except (TypeError, ValueError):
        clean_max_views = 20

    clean_max_views = max(1, min(clean_max_views, 100))
    return True, clean_max_views


def _register_saved_public_file(
    *,
    banned=None,
    file_id: str,
    server_name: str,
    original_name: str,
    client_ip: str,
    guest_token: str,
    lifetime: int | None,
    permanent: bool,
    thumb_path: str = "",
    view_limit_enabled: bool = False,
    max_views: int | None = None,
    password: str = "",
) -> tuple[str, int | None, bool]:
    uploaded_at = utcnow()
    expires_at = None if permanent else uploaded_at + timedelta(minutes=int(lifetime))

    db = load_db()
    db[file_id] = {
        "original_name": original_name,
        "server_name": server_name,
        "uploaded_at": uploaded_at.isoformat(timespec="seconds"),
        "expires_at": (expires_at.isoformat(timespec="seconds") if expires_at else ""),
        "permanent": bool(permanent),
        "ip": client_ip,
        "by_admin": bool(is_admin()),
        "guest_token": guest_token,
        "account_id": _account_id(),
        "views": 0,
        "status": initial_upload_status(server_name),
        "moderation_requested_at": uploaded_at.isoformat(timespec="seconds") if requires_image_moderation(server_name) else "",
        "moderated_at": "",
        "moderation_decision": "pending" if requires_image_moderation(server_name) else "not_required",
        "moderation_detector": "",
        "moderation_score": None,
        "deleted_at": "",
        "delete_reason": "",
        "thumb_path": thumb_path,
        "thumb_delete_at": "",
    }
    enabled, clean_max_views = _normalize_view_limit(view_limit_enabled, max_views)
    if enabled:
        db[file_id]["view_limit_enabled"] = True
        db[file_id]["max_views"] = clean_max_views
    if password:
        # Seule une empreinte du mot de passe est gardée : il ne peut pas être relu.
        db[file_id]["password_hash"] = generate_password_hash(password)

    if thumb_path:
        db[file_id]["thumb_delete_at"] = get_expected_thumb_delete_at(db[file_id])
    if banned and banned[0] == "similar" and db[file_id]["status"] == "pending":
        # ressemble fortement à une image déjà refusée : NudeNet n'est pas sollicité, l'admin décide
        from .moderation_service import mark_image_for_review
        mark_image_for_review(db, file_id, db[file_id], "empreinte", None, "deja_refusee")
    save_db(db)
    try:  # statistiques de l'admin (envois par jour)
        from .visitor_stats_service import record_upload
        record_upload()
    except Exception:
        pass
    if db[file_id].get("account_id"):
        try:  # total des envois du compte (même ceux qui expireront)
            from .account_service import count_uploads
            count_uploads(db[file_id]["account_id"])
        except Exception:
            current_app.logger.exception("Compteur d'envois du compte non mis à jour")
    from .legal_log_service import CREATION, record as legal_record
    legal_record(CREATION, file_id, ip=client_ip)   # registre légal (1 an, réquisitions)

    return file_id, lifetime, permanent


def save_saved_local_file(
    local_path: str,
    original_name: str,
    client_ip: str,
    guest_token: str,
    keep_requested: bool = False,
    view_limit_enabled: bool = False,
    max_views: int | None = None,
    password: str = "",
) -> tuple[str, int | None, bool]:
    file_id, server_name, dest, ext = _prepare_file_destination(original_name)
    lifetime, permanent = _resolve_web_lifetime(keep_requested)

    try:
        os.replace(local_path, dest)
        server_name, dest, ext, original_name = _convert_heic_to_jpeg(dest, server_name, ext, original_name)
        strip_uploaded_image(dest)
        banned = _check_banned(dest, client_ip)

        thumb_path = ""
        if is_image_extension(ext):
            try:
                thumb_path = create_thumbnail(dest, file_id)
            except Exception:
                thumb_path = ""
            create_medium(dest, file_id)

        return _register_saved_public_file(
            file_id=file_id,
            server_name=server_name,
            original_name=original_name,
            client_ip=client_ip,
            guest_token=guest_token,
            lifetime=lifetime,
            permanent=permanent,
            thumb_path=thumb_path,
            view_limit_enabled=view_limit_enabled,
            max_views=max_views,
            password=password,
            banned=banned,
        )
    except Exception:
        if os.path.exists(local_path):
            try:
                os.remove(local_path)
            except OSError:
                pass
        if os.path.exists(dest):
            try:
                os.remove(dest)
            except OSError:
                pass
        raise


def save_uploaded_file(
    file_storage,
    original_name: str,
    client_ip: str,
    guest_token: str,
    keep_requested: bool = False,
    view_limit_enabled: bool = False,
    max_views: int | None = None,
    max_size_bytes: int | None = None,
    password: str = "",
) -> tuple[str, int | None, bool]:
    file_id, server_name, dest, ext = _prepare_file_destination(original_name)
    check_upload_content(file_storage, ext)

    from . import photo_filter_service as pfs
    from .upload_profile_service import for_upload
    member = _is_member()
    # Profil d'envoi du compte (photos seulement) : taille, amélioration, filtre, format, informations.
    profile = for_upload() if is_image_extension(ext) else None
    enhance_requested = request.form.get("enhance_quality") in {"1", "on", "true", "yes"} and member
    enhance_strength = parse_strength(request.form.get("enhance_strength"))
    if profile and profile["enhance"] and not enhance_requested and "upload_profile" not in request.form:
        # (page d'envoi : l'amélioration du profil est déjà cochée dans le formulaire, qui décide)
        enhance_requested, enhance_strength = True, profile["enhance"]
    # Filtres photo et numérisation : une seule photo à la fois. Sans compte ni option avancée :
    # seulement les filtres les plus simples (la numérisation est une option avancée).
    photo_filter = pfs.parse_filter(request.form.get("photo_filter"))
    if not member and photo_filter not in pfs.BASIC_FILTERS:
        photo_filter = ""
    if photo_filter and _several_photos():
        photo_filter = ""
    filter_strength = pfs.parse_strength(request.form.get("filter_strength"))
    if not photo_filter and profile and profile["filter"]:
        photo_filter, filter_strength = profile["filter"], profile["filter_strength"]   # toutes les photos de l'envoi
    max_side = profile["max_side"] if profile else 0
    out_format = profile["format"] if profile else ""
    out_quality = profile["quality"] if profile else None
    metadata = profile["metadata"] if profile else "retirer"
    doc_corners = pfs.parse_corners(request.form.get("doc_corners")) if photo_filter == pfs.DOCUMENT else None
    doc_mode = (request.form.get("doc_mode") or "scan").strip().lower()
    # Recadrage au doigt : pour tout le monde, une seule photo à la fois (pas avec le mode Document,
    # dont les coins sont placés sur la photo entière).
    crop = pfs.parse_crop(request.form.get("crop_box"))
    if crop and (photo_filter == pfs.DOCUMENT or _several_photos()):
        crop = None
    applied = {"filter": ""}

    def _transform(rgb):
        if photo_filter == pfs.DOCUMENT:
            corners = doc_corners or pfs.detect_corners(rgb)[0]
            rgb = pfs.straighten(rgb, corners, doc_mode)
            applied["filter"] = pfs.DOCUMENT
        elif photo_filter and filter_strength > 0:
            rgb = pfs.apply_filter(rgb, photo_filter, filter_strength)
            applied["filter"] = photo_filter
        if enhance_requested and enhance_strength > 0:
            rgb = _enhance_rgb(rgb, enhance_strength)
        return rgb

    needs_pixels = (enhance_requested and enhance_strength > 0) or bool(photo_filter)
    wants_change = needs_pixels or bool(crop) or bool(max_side) or bool(out_format)
    if wants_change and can_enhance_extension(ext):
        original_bytes = file_storage.read()
        try:
            file_bytes = transform_image_bytes(original_bytes, ext, _transform if needs_pixels else None, crop=crop,
                                               max_side=max_side, out_format=out_format, quality=out_quality,
                                               metadata=metadata)
        except Exception:
            file_bytes = original_bytes

        # Photo HEIC améliorée = JPEG, format choisi dans le profil : on change l'extension pour que tout l'ouvre.
        new_ext = output_extension(ext, out_format)
        if file_bytes is not original_bytes and new_ext != ext:
            new_server_name = f"{file_id}{new_ext}"
            new_dest = os.path.join(current_app.config["UPLOAD_FOLDER"], new_server_name)
            if os.path.exists(new_dest):
                file_bytes = original_bytes
            else:
                server_name, dest, ext = new_server_name, new_dest, new_ext
                original_name = os.path.splitext(original_name)[0] + new_ext

        with open(dest, "wb") as f:
            f.write(file_bytes)
    else:
        file_storage.save(dest)

    # Content-Length peut être absent (transfert « chunked ») ou mensonger :
    # on vérifie donc la taille réellement écrite sur le disque.
    if max_size_bytes and os.path.getsize(dest) > int(max_size_bytes):
        try:
            os.remove(dest)
        except OSError:
            pass
        raise FileTooLargeError("Fichier trop volumineux.")

    pdf_pages = _check_pdf(dest) if ext == PDF_EXTENSION else 0
    # Photos iPhone -> JPEG, puis retire GPS, appareil, date… (sans toucher aux pixels ; PDF : l'auteur…).
    # Profil d'envoi d'un compte : informations gardées, ou toutes sauf la position.
    server_name, dest, ext, original_name = _convert_heic_to_jpeg(dest, server_name, ext, original_name, metadata)
    strip_uploaded_image(dest, metadata if is_image_extension(ext) else "retirer")
    banned = _check_banned(dest, client_ip)

    thumb_path = ""
    if is_image_extension(ext):
        try:
            thumb_path = create_thumbnail(dest, file_id)
        except Exception:
            thumb_path = ""
        create_medium(dest, file_id)
    elif pdf_pages:
        from .pdf_service import make_previews
        thumb_path = make_previews(dest, file_id)   # 1re page : aperçu et miniature

    lifetime, permanent = _resolve_web_lifetime(keep_requested)

    result = _register_saved_public_file(
        file_id=file_id,
        server_name=server_name,
        original_name=original_name,
        client_ip=client_ip,
        guest_token=guest_token,
        lifetime=lifetime,
        permanent=permanent,
        thumb_path=thumb_path,
        view_limit_enabled=view_limit_enabled,
        max_views=max_views,
        password=password,
        banned=banned,
    )
    if pdf_pages:
        db = load_db()
        if isinstance(db.get(file_id), dict):
            db[file_id]["pdf_pages"] = pdf_pages
            save_db(db)
    if applied["filter"]:
        db = load_db()
        if isinstance(db.get(file_id), dict):
            db[file_id]["photo_filter"] = applied["filter"]
            if applied["filter"] == pfs.DOCUMENT:
                db[file_id]["document_scan"] = True
            save_db(db)
    return result


def get_file_record(file_id: str):
    cleanup_expired_soon()
    db = load_db()
    meta = db.get(file_id)

    if not meta:
        return None, None, None

    if is_expired(meta):  # expiré mais pas encore nettoyé : on ne le sert plus
        return None, None, None

    if (meta.get("status") or "active").lower() != "active":
        return None, None, None

    server_name = os.path.basename(meta.get("server_name", ""))
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], server_name)

    if not server_name or not os.path.isfile(path):
        return None, None, None

    return db, meta, server_name


def delete_thumbnail_by_id(file_id: str) -> bool:
    cleanup_expired()
    db = load_db()
    meta = db.get(file_id)

    if not meta:
        return False

    thumb_path = (meta.get("thumb_path") or "").strip()
    if not thumb_path:
        return False

    deleted = delete_thumbnail_file(thumb_path)
    meta["thumb_path"] = ""
    meta["thumb_delete_at"] = ""
    db[file_id] = meta

    db, _ = purge_expired_thumbnails(db)
    save_db(db)
    return deleted or True

def delete_all_thumbnails() -> int:
    cleanup_expired()
    db = load_db()
    deleted_count = 0

    for file_id, meta in db.items():
        thumb_path = (meta.get("thumb_path") or "").strip()
        if thumb_path:
            if delete_thumbnail_file(thumb_path):
                deleted_count += 1
            meta["thumb_path"] = ""
            meta["thumb_delete_at"] = ""
            db[file_id] = meta

    db, _ = purge_expired_thumbnails(db)
    save_db(db)
    return deleted_count


def delete_by_id(file_id: str, reason: str = "deleted") -> bool:
    cleanup_expired()
    db = load_db()
    meta = db.get(file_id)

    if not meta:
        return False

    server_name = os.path.basename(meta.get("server_name", ""))
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], server_name) if server_name else ""

    deleted_anything = False
    status_before = (meta.get("status") or "active").lower()
    late_check = False
    if (reason == "deleted" and status_before == "pending" and server_name and os.path.isfile(path)
            and str(meta.get("moderation_decision") or "pending") == "pending"
            and requires_image_moderation(server_name)):
        # Supprimée par son auteur AVANT l'analyse : on garde une copie privée le temps que NudeNet
        # l'analyse juste après (pour savoir ce que le filtre en aurait pensé), puis la copie est effacée.
        try:
            from .nsfw_service import late_check_path, nudenet_ready
            if nudenet_ready():
                os.replace(path, late_check_path(file_id, server_name))
                deleted_anything = late_check = True
        except Exception:
            late_check = False
    if reason not in ("deleted", "view_limit", "account_deleted", "expired", "album_deleted", "inactive"):
        # Supprimée par l'admin ou par la modération : plus jamais publiée d'office sans analyse.
        from .moderation_service import _forget_approved
        _forget_approved(meta, path if server_name and os.path.isfile(path) else "")
    if server_name and os.path.isfile(path):
        try:  # image refusée : on garde son empreinte pour la refuser si elle revient
            from .image_ban_service import ban_file, ban_scope
            ban_file(path, reason, str(meta.get("moderation_label") or ""), file_id, ban_scope(meta, reason))
        except Exception:
            pass
    try:
        if server_name and os.path.isfile(path):
            os.remove(path)
            deleted_anything = True
    except Exception:
        pass
    remove_medium(file_id)
    remove_source(file_id)

    if not deleted_anything and (meta.get("status") or "active").lower() != "active":
        return True

    if meta.get("account_id"):
        try:  # image d'un membre refusée par la modération : un avertissement de plus pour le compte
            from .image_ban_service import BAN_REASONS
            if reason in BAN_REASONS and (meta.get("status") or "active").lower() in ("active", "pending"):
                from .account_service import add_strike
                add_strike(meta["account_id"])
        except Exception:
            pass

    meta["status"] = "deleted"
    meta["status_before_delete"] = status_before
    meta["deleted_at"] = utcnow().isoformat(timespec="seconds")
    meta["delete_reason"] = reason or "deleted"
    if late_check:
        meta["late_check"] = "queued"
    schedule_thumbnail_cleanup(meta)
    db[file_id] = meta

    db, _ = purge_expired_thumbnails(db)

    save_db(db)
    return True


def file_password_ok(meta: dict, password: str) -> bool:
    """Le mot de passe donné correspond-il à celui du fichier ?"""
    stored = (meta or {}).get("password_hash") or ""
    if not stored or not password:
        return False
    try:
        return check_password_hash(stored, password)
    except Exception:
        return False


def replace_file(file_id: str, file_storage, original_name: str, client_ip: str, max_size_bytes: int,
                 keep_source: bool = False, keep_reports: bool = False) -> dict:
    """Remplace le contenu d'un fichier en gardant son adresse (réservé aux membres).

    La nouvelle image repasse par tout le circuit d'un envoi : taille, conversion HEIC, retrait des
    métadonnées, images interdites, puis NudeNet (elle reste privée jusqu'à la décision).
    La date d'expiration, les vues, le mot de passe et la limite de vues ne changent pas.
    """
    db = load_db()
    meta = db.get(file_id)
    if not isinstance(meta, dict):
        raise FileNotFoundError(file_id)
    restoring = (meta.get("status") or "").lower() == "deleted"
    if restoring and not can_replace_removed(meta, meta.get("account_id")):
        raise FileNotFoundError(file_id)
    if not restoring and (meta.get("status") or "active").lower() not in ("active", "pending"):
        raise FileNotFoundError(file_id)

    _tmp_id, tmp_name, tmp_dest, ext = _prepare_file_destination(original_name)
    check_upload_content(file_storage, ext)
    file_storage.save(tmp_dest)
    try:
        if max_size_bytes and os.path.getsize(tmp_dest) > int(max_size_bytes):
            raise FileTooLargeError("Fichier trop volumineux.")
        pdf_pages = _check_pdf(tmp_dest) if ext == PDF_EXTENSION else 0
        tmp_name, tmp_dest, ext, original_name = _convert_heic_to_jpeg(tmp_dest, tmp_name, ext, original_name)
        strip_uploaded_image(tmp_dest)
        banned = _check_banned(tmp_dest, client_ip)
    except Exception:
        if os.path.exists(tmp_dest):
            try:
                os.remove(tmp_dest)
            except OSError:
                pass
        raise

    folder = current_app.config["UPLOAD_FOLDER"]
    old_name = os.path.basename(str(meta.get("server_name") or ""))
    new_name = f"{file_id}{ext}"
    if old_name and old_name != new_name:
        try:
            os.remove(os.path.join(folder, old_name))
        except OSError:
            pass
    os.replace(tmp_dest, os.path.join(folder, new_name))
    remove_medium(file_id)
    if not keep_source:
        remove_source(file_id)  # nouvelle photo : l'ancienne photo d'origine ne sert plus

    old_thumb = (meta.get("thumb_path") or "").strip()
    if old_thumb:
        delete_thumbnail_file(old_thumb)
    thumb_path = ""
    if is_image_extension(ext):
        try:
            thumb_path = create_thumbnail(os.path.join(folder, new_name), file_id)
        except Exception:
            thumb_path = ""
        create_medium(os.path.join(folder, new_name), file_id)
    elif pdf_pages:
        from .pdf_service import make_previews
        thumb_path = make_previews(os.path.join(folder, new_name), file_id)

    db = load_db()
    meta = db.get(file_id) or meta
    if pdf_pages:
        meta["pdf_pages"] = pdf_pages
    else:
        meta.pop("pdf_pages", None)
    meta.pop("moderation_page", None)
    now = utcnow().isoformat(timespec="seconds")
    needs_check = requires_image_moderation(new_name)
    meta.update({
        "original_name": original_name,
        "server_name": new_name,
        "status": initial_upload_status(new_name),
        "moderation_requested_at": now if needs_check else "",
        "moderated_at": "",
        "moderation_decision": "pending" if needs_check else "not_required",
        "moderation_detector": "",
        "moderation_score": None,
        "moderation_label": "",
        "moderation_attempts": 0,
        "reports": (meta.get("reports") or []) if keep_reports else [],
        "thumb_path": thumb_path,
        "thumb_delete_at": "",
        "replaced_at": now,
        "replace_count": int(meta.get("replace_count") or 0) + 1,
        "ip": client_ip,
    })
    if not keep_source:
        meta.pop("photo_filter", None)
        meta.pop("photo_filter_strength", None)
    if restoring:  # image retirée par la modération, remplacée par une autre : le lien reprend vie
        for key in ("deleted_at", "delete_reason", "status_before_delete"):
            meta.pop(key, None)
        meta["restored_after_removal"] = now
    if thumb_path:
        meta["thumb_delete_at"] = get_expected_thumb_delete_at(meta)
    db[file_id] = meta
    if banned and banned[0] == "similar" and meta["status"] == "pending":
        from .moderation_service import mark_image_for_review
        mark_image_for_review(db, file_id, meta, "empreinte", None, "deja_refusee")
    save_db(db)
    from .legal_log_service import MODIFICATION, record as legal_record
    legal_record(MODIFICATION, file_id, ip=client_ip)   # registre légal (1 an, réquisitions)
    return meta


class FilterError(Exception):
    """Le filtre ne peut pas être appliqué à cette image (message lisible par le membre)."""


def set_photo_filter(file_id: str, account_id: str, filter_name: str, strength: int,
                     client_ip: str, max_size_bytes: int) -> dict:
    """Change le filtre d'une image déjà envoyée par un membre, en gardant son lien.

    ``filter_name`` vide = « Normal » (retour à la photo d'origine). La photo repasse par tout le circuit
    d'un remplacement (métadonnées, images interdites, NudeNet) : elle redevient visible après la vérification.
    Les vues, l'expiration, le mot de passe et les signalements ne changent pas.
    """
    import io

    from werkzeug.datastructures import FileStorage

    from . import photo_filter_service as pfs

    meta = load_db().get(file_id)
    if not isinstance(meta, dict) or not account_id or meta.get("account_id") != account_id:
        raise FileNotFoundError(file_id)
    if (meta.get("status") or "active").lower() != "active":
        raise FilterError("Cette image n'est pas en ligne : le filtre se change une fois qu'elle est vérifiée.")

    folder = current_app.config["UPLOAD_FOLDER"]
    server_name = os.path.basename(str(meta.get("server_name") or ""))
    current = os.path.join(folder, server_name) if server_name else ""
    ext = os.path.splitext(server_name)[1].lower()
    if not current or not os.path.isfile(current) or ext not in IMAGE_EXTENSIONS or not can_enhance_extension(ext):
        raise FilterError("Les filtres s'appliquent aux photos (JPG, PNG, WebP…), pas aux autres fichiers.")

    name = pfs.parse_filter(filter_name)
    if filter_name and (not name or name == pfs.DOCUMENT):
        raise FilterError("Ce filtre n'existe pas.")
    strength = pfs.parse_strength(strength)
    had_source = find_source(file_id)

    if name and strength > 0:
        src_path = had_source or current
        with open(src_path, "rb") as fh:
            src_bytes = fh.read()
        new_bytes = transform_image_bytes(src_bytes, ext, lambda rgb: pfs.apply_filter(rgb, name, strength))
        if new_bytes is src_bytes:
            raise FilterError("Cette photo ne peut pas être filtrée (image animée ou illisible).")
    else:
        # « Normal » : on remet la photo d'origine.
        name = ""
        if not had_source:
            raise FilterError("Cette photo est déjà sans filtre.")
        with open(had_source, "rb") as fh:
            new_bytes = fh.read()

    created_source = ""
    if not had_source and name:
        os.makedirs(source_dir(), exist_ok=True)
        created_source = os.path.join(source_dir(), f"{os.path.basename(file_id)}{ext}")
        try:
            shutil.copyfile(current, created_source)
        except OSError:
            raise FilterError("Impossible de garder la photo d'origine pour le moment. Réessayez plus tard.")

    filename = os.path.splitext(str(meta.get("original_name") or "photo"))[0] + ext
    storage = FileStorage(stream=io.BytesIO(new_bytes), filename=filename)
    try:
        meta = replace_file(file_id, storage, filename, client_ip, max_size_bytes,
                            keep_source=True, keep_reports=True)
    except Exception:
        if created_source:
            try:
                os.remove(created_source)
            except OSError:
                pass
        raise

    if not name:
        remove_source(file_id)  # retour à la photo d'origine : la copie ne sert plus
    db = load_db()
    meta = db.get(file_id) or meta
    if name:
        meta["photo_filter"] = name
        meta["photo_filter_strength"] = strength
    else:
        meta.pop("photo_filter", None)
        meta.pop("photo_filter_strength", None)
    db[file_id] = meta
    save_db(db)
    return meta
