"""Journal des connexions aux comptes (pour l'admin) : date, compte, appareil et ce qui s'est passé.

Rien de plus : ni adresse IP, ni localisation (l'appareil est seulement « Chrome sur Android »…).
Gardé 90 jours, 3 000 lignes au plus ; les lignes d'un compte sont effacées avec lui.
"""
import logging
from datetime import timedelta

from flask import request

from .json_services import _json_lock, _json_path, _read_json_file, _write_json_file
from .time_service import parse_dt, utcnow

_log = logging.getLogger(__name__)

_FILE = "account_logins.json"
KEEP_DAYS = 90
MAX_LINES = 3000

LOGIN = "connexion"
NEW_DEVICE = "nouvel_appareil"
BAD_PASSWORD = "mot_de_passe"
LOCKED = "bloque"
SUSPENDED = "suspendu"

LABELS = {
    LOGIN: ("✅", "Connexion"),
    NEW_DEVICE: ("🆕", "Connexion depuis un nouvel appareil (code reçu par mail validé)"),
    BAD_PASSWORD: ("❌", "Mot de passe incorrect"),
    LOCKED: ("⛔", "Bloqué : trop d'essais ratés"),
    SUSPENDED: ("🚫", "Refusé : compte suspendu"),
}


def _load() -> list:
    try:
        data = _read_json_file(_json_path(_FILE), [])
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _fresh(lines: list) -> list:
    limit = utcnow() - timedelta(days=KEEP_DAYS)
    kept = []
    for line in lines:
        at = parse_dt(str(line.get("at") or "")) if isinstance(line, dict) else None
        if at and at >= limit:
            kept.append(line)
    return kept[-MAX_LINES:]


def record(account_id: str, event: str) -> None:
    """Ajoute une ligne au journal (sans jamais bloquer la connexion si l'écriture échoue)."""
    if not account_id or event not in LABELS:
        return
    try:
        from .device_service import label_from_user_agent
        line = {"at": utcnow().isoformat(timespec="seconds"), "account_id": account_id, "event": event,
                "device": label_from_user_agent(request.headers.get("User-Agent", ""))}
        with _json_lock:
            lines = _fresh(_load())
            lines.append(line)
            _write_json_file(_json_path(_FILE), lines)
    except Exception:
        _log.exception("Journal des connexions non mis à jour")


def forget_account(account_id: str) -> None:
    """Compte supprimé : ses lignes disparaissent du journal."""
    try:
        with _json_lock:
            lines = [x for x in _load() if isinstance(x, dict) and x.get("account_id") != account_id]
            _write_json_file(_json_path(_FILE), lines)
    except Exception:
        _log.exception("Lignes du journal des connexions non effacées")


def recent(limit: int = 200, account_id: str = "") -> list[dict]:
    """Les dernières lignes, les plus récentes d'abord, prêtes pour la page de l'admin."""
    from .account_service import all_accounts
    emails = {aid: rec.get("email") or "" for aid, rec in all_accounts().items()}
    out = []
    for line in reversed(_fresh(_load())):
        if account_id and line.get("account_id") != account_id:
            continue
        icon, label = LABELS.get(line.get("event"), ("•", line.get("event") or ""))
        out.append({"at": line.get("at") or "", "email": emails.get(line.get("account_id"), "compte supprimé"),
                    "account_id": line.get("account_id") or "", "icon": icon, "label": label,
                    "device": line.get("device") or "", "alert": line.get("event") in (BAD_PASSWORD, LOCKED, SUSPENDED)})
        if len(out) >= limit:
            break
    return out
