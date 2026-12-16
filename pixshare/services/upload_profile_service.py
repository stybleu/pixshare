"""Profils d'envoi des comptes : des réglages tout prêts appliqués à chaque photo envoyée.

Un profil (5 au plus par compte, l'un d'eux « par défaut ») fixe :
- la taille maximale (côté le plus long ; jamais agrandie) ;
- l'amélioration (légère, moyenne, forte) et un filtre photo (pour toutes les photos de l'envoi) ;
- les informations de la photo : tout retirer (comme avant), garder tout sauf la position GPS, ou tout garder ;
- le format : celui d'origine, JPEG ou WebP, avec une qualité (poids du fichier) ;
- la durée de conservation et le nombre de vues maximum (préremplis sur la page d'envoi, modifiables).

Ce que la personne choisit au moment d'envoyer (filtre d'une photo, amélioration, recadrage) passe avant le profil.
Les vidéos, les sons et les PDF ne sont pas touchés (ils restent toujours nettoyés de leurs informations).
"""
import secrets

from flask import request

from . import account_service as accounts
from .json_services import _json_lock, save_json

MAX_PROFILES = 5
NAME_MAX = 40
SIDES = (0, 800, 1280, 1600, 1920, 2560, 3840)
ENHANCE = {0: "Aucune", 10: "Légère", 20: "Moyenne", 30: "Forte"}
METADATA = {
    "retirer": "Tout retirer (recommandé)",
    "sans_gps": "Garder, sauf la position GPS",
    "garder": "Tout garder, position GPS comprise",
}
FORMATS = {"": "Format d'origine", "jpeg": "JPEG", "webp": "WebP"}
QUALITY_DEFAULT = 85


def _int(value, default=0):
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def clean(raw: dict) -> dict:
    """Profil propre, valeurs ramenées dans ce qui est permis."""
    from . import photo_filter_service as pfs
    from .settings_service import ALLOWED_LIFETIMES

    raw = raw if isinstance(raw, dict) else {}
    side = _int(raw.get("max_side"))
    enhance = _int(raw.get("enhance"))
    photo_filter = str(raw.get("filter") or "").strip().lower()
    metadata = str(raw.get("metadata") or "retirer")
    out_format = str(raw.get("format") or "").strip().lower()
    lifetime = _int(raw.get("lifetime"))
    views = _int(raw.get("max_views"))
    return {
        "id": str(raw.get("id") or "")[:16],
        "name": " ".join(str(raw.get("name") or "").split())[:NAME_MAX] or "Mon profil",
        "max_side": side if side in SIDES else 0,
        "enhance": enhance if enhance in ENHANCE else 0,
        "filter": photo_filter if photo_filter in pfs.FILTERS else "",
        "filter_strength": max(5, min(100, _int(raw.get("filter_strength"), 100))),
        "metadata": metadata if metadata in METADATA else "retirer",
        "format": out_format if out_format in FORMATS else "",
        "quality": max(40, min(100, _int(raw.get("quality"), QUALITY_DEFAULT))),
        "lifetime": lifetime if lifetime in ALLOWED_LIFETIMES else 0,
        "max_views": max(0, min(100, views)),
    }


def profiles(rec) -> list:
    items = (rec or {}).get("upload_profiles") if isinstance(rec, dict) else None
    return [clean(p) for p in items if isinstance(p, dict) and p.get("id")][:MAX_PROFILES] if isinstance(items, list) else []


def default_id(rec) -> str:
    wanted = str((rec or {}).get("upload_profile_default") or "")
    return wanted if any(p["id"] == wanted for p in profiles(rec)) else ""


def get(rec, profile_id: str):
    return next((p for p in profiles(rec) if p["id"] == profile_id), None)


def _write(account_id: str, items: list, default: str | None = None) -> None:
    with _json_lock:
        data = accounts._load()
        rec = data["accounts"].get(account_id)
        if not isinstance(rec, dict):
            return
        rec["upload_profiles"] = items
        if default is not None:
            rec["upload_profile_default"] = default
        if not any(p["id"] == rec.get("upload_profile_default") for p in items):
            rec["upload_profile_default"] = ""
        save_json(accounts.ACCOUNTS_FILE, data)


def save(account_id: str, form) -> tuple[bool, str]:
    """Crée ou modifie un profil d'après le formulaire. Renvoie (réussi, message)."""
    rec = accounts.get_account(account_id)
    if not rec:
        return False, "Compte introuvable."
    items = profiles(rec)
    profile = clean({key: form.get(key) for key in ("id", "name", "max_side", "enhance", "filter", "filter_strength",
                                                     "metadata", "format", "quality", "lifetime", "max_views")})
    existing = next((i for i, p in enumerate(items) if p["id"] == profile["id"]), None) if profile["id"] else None
    if existing is None:
        if len(items) >= MAX_PROFILES:
            return False, f"{MAX_PROFILES} profils au plus : modifiez ou supprimez-en un."
        profile["id"] = secrets.token_urlsafe(6)
        items.append(profile)
    else:
        items[existing] = profile
    make_default = (form.get("make_default") or "") in {"1", "on", "true", "yes"}
    default = profile["id"] if make_default or len(items) == 1 else None
    if not make_default and existing is not None and rec.get("upload_profile_default") == profile["id"]:
        default = ""
    _write(account_id, items, default)
    return True, f"Profil « {profile['name']} » enregistré."


def delete(account_id: str, profile_id: str) -> bool:
    rec = accounts.get_account(account_id)
    items = profiles(rec)
    kept = [p for p in items if p["id"] != profile_id]
    if len(kept) == len(items):
        return False
    _write(account_id, kept)
    return True


def set_default(account_id: str, profile_id: str) -> bool:
    rec = accounts.get_account(account_id)
    if profile_id and not get(rec, profile_id):
        return False
    _write(account_id, profiles(rec), profile_id or "")
    return True


def for_upload():
    """Profil à appliquer à cet envoi (compte connecté seulement). Le choix de la page d'envoi passe avant ;
    sans ce champ (autre façon d'envoyer), c'est le profil par défaut."""
    rec = accounts.current_account()
    if not rec:
        return None
    try:
        if "upload_profile" in request.form:
            return get(rec, str(request.form.get("upload_profile") or ""))
    except RuntimeError:
        return None
    return get(rec, default_id(rec))


def summary(profile: dict) -> str:
    """Résumé lisible : « 1920 px max · Vintage · amélioration légère · WebP 80 % · sans GPS · 7 jours · 50 vues »."""
    from . import photo_filter_service as pfs
    from .settings_service import LIFETIME_CHOICES

    parts = []
    parts.append(f"{profile['max_side']} px max" if profile["max_side"] else "taille d'origine")
    if profile["filter"]:
        parts.append(f"filtre {pfs.FILTERS[profile['filter']]['label']}"
                     + (f" {profile['filter_strength']} %" if profile["filter_strength"] < 100 else ""))
    if profile["enhance"]:
        parts.append(f"amélioration {ENHANCE[profile['enhance']].lower()}")
    if profile["format"]:
        parts.append(f"{FORMATS[profile['format']]} qualité {profile['quality']} %")
    parts.append({"retirer": "informations retirées", "sans_gps": "informations gardées sauf GPS",
                  "garder": "toutes les informations gardées (GPS compris)"}[profile["metadata"]])
    if profile["lifetime"]:
        from .translation_service import translate
        parts.append(f"durée : {translate(dict(LIFETIME_CHOICES).get(profile['lifetime'], ''))}")
    if profile["max_views"]:
        parts.append(f"{profile['max_views']} vues max")
    return " · ".join(parts)
