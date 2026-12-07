"""Admin réservé à un seul appareil.

L'appareil choisi garde un jeton aléatoire dans un cookie ; le serveur n'en garde que l'empreinte.
Sur tout autre appareil, l'admin, sa connexion et les liens des mails de modération sont fermés.

Appareil perdu ou en panne :
- depuis un autre appareil, la page de connexion ne demande aucun mot de passe : elle envoie seulement
  un lien à l'adresse des alertes de modération (MAIL_TO), valable 30 minutes ;
- en dernier recours (mails en panne) : ADMIN_DEVICE_RESET=1 sur Render suspend la restriction,
  le temps de réserver un nouvel appareil, puis on retire la variable.
"""
import hashlib
import hmac
import logging
import os
import secrets

from flask import current_app, g, request

from .json_services import _json_lock, _json_path, _read_json_file, _write_json_file
from .time_service import utcnow

_log = logging.getLogger(__name__)

COOKIE = "pixshare_admin_device"
COOKIE_MAX_AGE = 400 * 24 * 3600     # le maximum gardé par les navigateurs ; renouvelé à chaque visite admin
CONFIRM_MAX_AGE = 30 * 60            # lien du mail de changement d'appareil
RESEND_AFTER = 120                   # pas plus d'un mail toutes les 2 minutes…
MAX_PER_DAY = 10                     # …ni plus de 10 par jour (le bouton est visible de tous)
_FILE = "admin_device.json"
_SALT = "pixshare-admin-device"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _load() -> dict:
    try:
        data = _read_json_file(_json_path(_FILE), {})
        return data if isinstance(data, dict) else {}
    except Exception:
        _log.exception("Réservation de l'appareil admin illisible : admin ouvert à tous les appareils")
        return {}


def _save(data: dict) -> None:
    with _json_lock:
        _write_json_file(_json_path(_FILE), data)


def reset_active() -> bool:
    """Secours : ADMIN_DEVICE_RESET=1 sur Render suspend la restriction."""
    value = os.environ.get("ADMIN_DEVICE_RESET") or current_app.config.get("ADMIN_DEVICE_RESET") or ""
    return str(value).strip().lower() in {"1", "true", "yes", "oui", "on"}


def status() -> dict:
    """Pour la page des paramètres : réservé ? à cet appareil ? depuis quand ? secours actif ?"""
    data = _load()
    return {
        "reserved": bool(data.get("hash")),
        "this_device": this_device(),
        "label": data.get("label") or "",
        "at": data.get("at") or "",
        "reset": reset_active(),
    }


def this_device() -> bool:
    data = _load()
    token = request.cookies.get(COOKIE) or ""
    return bool(data.get("hash") and token) and hmac.compare_digest(_digest(token), data["hash"])


def allowed() -> bool:
    """Cet appareil peut-il ouvrir l'admin ? (calculé une fois par requête)"""
    cached = getattr(g, "_pix_admin_device_ok", None)
    if cached is None:
        cached = reset_active() or not _load().get("hash") or this_device()
        g._pix_admin_device_ok = cached
    return cached


def device_label() -> str:
    """« Android · Chrome », « iPhone · Safari »… pour reconnaître l'appareil réservé."""
    ua = request.headers.get("User-Agent", "")
    system = next((name for key, name in (("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"),
                                           ("Windows", "Windows"), ("Mac OS", "Mac"), ("CrOS", "Chromebook"),
                                           ("Linux", "Linux")) if key in ua), "Appareil")
    browser = next((name for key, name in (("SamsungBrowser", "Samsung Internet"), ("Edg/", "Edge"), ("OPR/", "Opera"),
                                            ("Firefox", "Firefox"), ("Chrome", "Chrome"), ("Safari", "Safari")) if key in ua), "")
    return f"{system} · {browser}" if browser else system


def _set_cookie(response, token: str) -> None:
    response.set_cookie(COOKIE, token, max_age=COOKIE_MAX_AGE, httponly=True, path="/",
                        secure=bool(current_app.config.get("SESSION_COOKIE_SECURE")), samesite="Lax")


def reserve(response) -> None:
    """Réserve l'admin à l'appareil qui fait la requête (remplace l'appareil précédent)."""
    token = secrets.token_urlsafe(32)
    _save({"hash": _digest(token), "label": device_label(), "at": utcnow().isoformat(timespec="minutes")})
    g._pix_admin_device_ok = True
    _set_cookie(response, token)


def release() -> None:
    """Plus de réservation : l'admin redevient accessible depuis tout appareil."""
    _save({})
    g._pix_admin_device_ok = True


def refresh(response) -> None:
    """Sur l'appareil réservé, le cookie est renouvelé à chaque visite (il ne se périme pas)."""
    token = request.cookies.get(COOKIE) or ""
    if token and this_device():
        _set_cookie(response, token)


# ---------- changement d'appareil confirmé par mail ----------

def _serializer():
    from itsdangerous import URLSafeTimedSerializer
    return URLSafeTimedSerializer(str(current_app.config.get("SECRET_KEY") or current_app.secret_key), salt=_SALT)


def start_change() -> tuple[str | None, str]:
    """Prépare un lien de confirmation (un seul valable à la fois). Renvoie (jeton, "") ou (None, raison)."""
    data = _load()
    last = data.get("pending_at")
    if last:
        try:
            from datetime import datetime
            if (utcnow() - datetime.fromisoformat(last)).total_seconds() < RESEND_AFTER:
                return None, "Un mail vient déjà d'être envoyé : regarde ta boîte (et les indésirables)."
        except ValueError:
            pass
    today = utcnow().date().isoformat()
    count = int(data.get("sent_count") or 0) if data.get("sent_day") == today else 0
    if count >= MAX_PER_DAY:
        return None, "Trop de demandes aujourd'hui. Réessaie demain, ou ADMIN_DEVICE_RESET=1 sur Render."
    nonce = secrets.token_urlsafe(24)
    data.update({"pending": _digest(nonce), "pending_at": utcnow().isoformat(timespec="seconds"),
                 "sent_day": today, "sent_count": count + 1})
    _save(data)
    return _serializer().dumps({"n": nonce}), ""


def check_change(token: str) -> tuple[bool, str]:
    """Le lien du mail est-il valable ? (le dernier envoyé, moins de 30 minutes)"""
    from itsdangerous import BadSignature, SignatureExpired
    try:
        nonce = str(_serializer().loads(token, max_age=CONFIRM_MAX_AGE).get("n") or "")
    except SignatureExpired:
        return False, "Ce lien a expiré (30 minutes). Recommence depuis la page de connexion."
    except (BadSignature, AttributeError, TypeError):
        return False, "Ce lien n'est pas valable."
    pending = _load().get("pending") or ""
    if not (nonce and pending and hmac.compare_digest(_digest(nonce), pending)):
        return False, "Ce lien a déjà servi ou a été remplacé par un plus récent."
    return True, ""


def finish_change(response) -> None:
    """Le lien est confirmé : cet appareil devient le seul autorisé."""
    reserve(response)
