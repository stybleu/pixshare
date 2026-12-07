from __future__ import annotations

import json
import logging
import os

from pixshare.services.json_services import json_exists, load_json, save_json
from pixshare.services.theme_service import clean_choice

SETTINGS_FILENAME = "settings.json"

DEFAULT_SETTINGS = {
    "upload_service_enabled": True,
    "max_upload_size_mb": 100,
    "allow_permanent_files": True,
    "default_lifetime_minutes": 10,
    # Durée maximale proposée aux membres. None = variable MAX_LIFETIME_MIN (1 an par défaut).
    "max_lifetime_minutes": None,
    # Comptes : inscriptions ouvertes, et limites des visiteurs sans compte.
    "accounts_enabled": True,
    "guest_max_lifetime_minutes": 120,
    "guest_max_upload_size_mb": 10,
    "guest_uploads_per_hour": 10,
    "guest_pass_per_hour": 1,
    "guest_pass_max_lifetime_minutes": 1440,
    "guest_pass_max_upload_size_mb": 30,
    "member_uploads_per_hour": 100,
    # Lien « Soutenir PixShare » (Ko-fi...). "" = variable SUPPORT_URL, sinon pas de bouton.
    "support_url": "",
    # Petit avion « Soutenez PixShare » (une fois par jour et par visiteur), si un lien de dons existe.
    "support_plane": True,
    "support_plane_hours": 24,   # temps minimum entre deux passages pour un même visiteur (0 = à chaque page)
    "support_plane_mishaps": True,   # parfois une panne pour rire (crash ou moteur en feu)
    "thumbnail_retention_hours": 24,
    "keep_thumbnails": True,
    # Modération NudeNet. None = valeur de l'environnement (NSFW_*), tant que l'admin n'a rien enregistré.
    "nsfw_auto_moderation": None,
    "nsfw_review_threshold": None,
    "nsfw_block_threshold": None,
    "nsfw_tiling": True,
    "nsfw_classes": None,
    "nsfw_member_review_threshold": None,
    "nsfw_member_block_threshold": None,
    "nsfw_member_classes": None,
    "nsfw_member_reject_direct": False,
    # Admin absent : sans activité dans l'admin, le filtre décide seul et supprime les images douteuses.
    "admin_absent_mode": True,
    "admin_absent_after_minutes": 15,
    "admin_absent_members": True,
    # Modération : refus avant suspension d'un compte, blocage automatique des IP (None = variables Render).
    "member_strikes_max": 3,
    # Albums des membres (le plafond en Mo protège le petit disque : à monter avec un plus gros disque).
    "albums_enabled": True,
    "albums_per_member": 20,
    "album_max_photos": 500,
    "album_max_mb": 200,
    "album_guest_per_hour": 60,
    "album_guestbook_per_hour": 5,
    "auto_block_rejections": None,
    "auto_block_hours": None,
    # Thème de saison : "" = variable SEASON_THEME ou automatique (voir theme_service).
    "season_theme": "",
    # Ciel selon l'heure : None = variable SKY_THEME (activé par défaut).
    "sky_enabled": None,
}

NSFW_MIN_THRESHOLD = 0.05
NSFW_MAX_THRESHOLD = 1.0

# Parties du corps que NudeNet sait reconnaître et que l'admin peut surveiller : (nom NudeNet, libellé).
# NudeNet ne reconnaît pas les cuisses.
NSFW_CLASS_GROUPS = (
    ("Zones intimes exposées", (
        ("FEMALE_BREAST_EXPOSED", "Poitrine de femme"),
        ("FEMALE_GENITALIA_EXPOSED", "Parties génitales de femme"),
        ("MALE_GENITALIA_EXPOSED", "Parties génitales d'homme"),
        ("BUTTOCKS_EXPOSED", "Fesses"),
        ("ANUS_EXPOSED", "Anus"),
    )),
    ("Zones intimes couvertes (sous-vêtements, tissu)", (
        ("FEMALE_BREAST_COVERED", "Poitrine de femme couverte"),
        ("FEMALE_GENITALIA_COVERED", "Parties génitales de femme couvertes"),
        ("BUTTOCKS_COVERED", "Fesses couvertes"),
        ("ANUS_COVERED", "Anus couvert"),
    )),
    ("Autres zones", (
        ("MALE_BREAST_EXPOSED", "Torse d'homme nu"),
        ("BELLY_EXPOSED", "Ventre"),
        ("ARMPITS_EXPOSED", "Aisselles"),
        ("FEET_EXPOSED", "Pieds"),
    )),
)
NSFW_CLASS_NAMES = tuple(name for _group, items in NSFW_CLASS_GROUPS for name, _label in items)
NSFW_CLASS_LABELS = {name: label for _group, items in NSFW_CLASS_GROUPS for name, label in items}


def nsfw_class_label(name) -> str:
    """Nom français d'une partie détectée par NudeNet (le nom d'origine si elle est inconnue)."""
    name = str(name or "")
    special = {"signalement": "Signalée par des visiteurs", "analyse_impossible": "Analyse impossible",
               "deja_refusee": "Ressemble à une image déjà refusée"}
    return special.get(name) or NSFW_CLASS_LABELS.get(name, name)

# Durées proposées (minutes, clé de traduction du libellé).
LIFETIME_CHOICES = (
    (2, "minutes_2"), (5, "minutes_5"), (10, "minutes_10"), (20, "minutes_20"), (30, "minutes_30"),
    (60, "hour_1"), (120, "hours_2"), (360, "hours_6"), (720, "hours_12"),
    (1440, "day_1"), (2880, "days_2"), (4320, "days_3"), (10080, "days_7"),
    (20160, "days_14"), (43200, "days_30"), (129600, "days_90"), (525600, "year_1"),
)
ALLOWED_LIFETIMES = {minutes for minutes, _key in LIFETIME_CHOICES}
# Durées possibles pour le maximum (à partir d'1 heure).
MAX_LIFETIME_CHOICES = tuple(minutes for minutes, _key in LIFETIME_CHOICES if minutes >= 60)
# Durées possibles pour le maximum des visiteurs sans compte (à partir de 10 minutes).
GUEST_MAX_LIFETIME_CHOICES = tuple(minutes for minutes, _key in LIFETIME_CHOICES if minutes >= 10)
ACCOUNT_KEYS = ("accounts_enabled", "guest_max_lifetime_minutes", "guest_max_upload_size_mb",
                "guest_uploads_per_hour", "member_uploads_per_hour", "guest_pass_per_hour",
                "guest_pass_max_lifetime_minutes", "guest_pass_max_upload_size_mb")


ENV_SETTINGS = "PIXSHARE_SETTINGS"
# Réglages exportés vers Render (allow_permanent_files : option retirée).
EXPORTED_KEYS = tuple(key for key in DEFAULT_SETTINGS if key != "allow_permanent_files")


def env_settings() -> dict:
    """Réglages enregistrés dans la variable Render PIXSHARE_SETTINGS (JSON), {} si absente ou invalide."""
    raw = (os.environ.get(ENV_SETTINGS) or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        logging.getLogger(__name__).warning("Variable %s invalide (JSON attendu) : ignorée.", ENV_SETTINGS)
        return {}
    return {key: value for key, value in data.items() if key in EXPORTED_KEYS} if isinstance(data, dict) else {}


def ensure_settings_file() -> None:
    # Après un déploiement (aucun disque persistant), on repart des réglages sauvegardés dans Render.
    if not json_exists(SETTINGS_FILENAME):
        initial = DEFAULT_SETTINGS.copy()
        initial.update(env_settings())
        save_json(SETTINGS_FILENAME, initial)


def export_settings() -> str:
    """Valeur à copier dans la variable Render PIXSHARE_SETTINGS."""
    current = load_settings()
    data = {key: current.get(key) for key in EXPORTED_KEYS}
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def export_matches_env() -> bool:
    """La variable Render contient-elle exactement les réglages actuels ?"""
    return env_settings() == json.loads(export_settings())


def load_settings() -> dict:
    ensure_settings_file()
    data = load_json(SETTINGS_FILENAME, {})

    if not isinstance(data, dict):
        return DEFAULT_SETTINGS.copy()

    settings = DEFAULT_SETTINGS.copy()
    settings.update(data)
    settings["upload_service_enabled"] = bool(settings.get("upload_service_enabled", True))
    settings["max_upload_size_mb"] = get_valid_max_upload_size_mb(settings.get("max_upload_size_mb"))
    settings["allow_permanent_files"] = bool(settings.get("allow_permanent_files", True))
    settings["default_lifetime_minutes"] = get_valid_lifetime(settings.get("default_lifetime_minutes"))
    settings["max_lifetime_minutes"] = get_valid_max_lifetime(settings.get("max_lifetime_minutes"))
    settings["thumbnail_retention_hours"] = get_valid_thumbnail_retention_hours(settings.get("thumbnail_retention_hours"))
    settings["keep_thumbnails"] = bool(settings.get("keep_thumbnails", True))
    settings.update(_clean_nsfw_settings(settings))
    settings.update(clean_account_settings(settings))
    settings.update(clean_absent_settings(settings))
    settings.update(clean_moderation_settings(settings))
    settings.update(clean_album_settings(settings))
    return settings


def save_settings(settings: dict) -> dict:
    ensure_settings_file()

    clean_settings = {
        "upload_service_enabled": bool(settings.get("upload_service_enabled", True)),
        "max_upload_size_mb": get_valid_max_upload_size_mb(settings.get("max_upload_size_mb")),
        "allow_permanent_files": bool(settings.get("allow_permanent_files", True)),
        "default_lifetime_minutes": get_valid_lifetime(settings.get("default_lifetime_minutes")),
        "thumbnail_retention_hours": get_valid_thumbnail_retention_hours(settings.get("thumbnail_retention_hours")),
        "keep_thumbnails": bool(settings.get("keep_thumbnails", True)),
    }

    # Les réglages NudeNet absents de `settings` (autre formulaire) gardent leur valeur actuelle.
    current = load_settings()
    nsfw_source = {key: settings.get(key, current.get(key)) for key in NSFW_KEYS}
    clean_settings.update(_clean_nsfw_settings(nsfw_source))
    clean_settings["support_url"] = clean_support_url(settings.get("support_url", current.get("support_url", "")))
    clean_settings["support_plane"] = settings.get("support_plane", current.get("support_plane", True)) is not False
    clean_settings["support_plane_hours"] = get_plane_hours(settings.get("support_plane_hours", current.get("support_plane_hours")))
    clean_settings["support_plane_mishaps"] = settings.get("support_plane_mishaps", current.get("support_plane_mishaps", True)) is not False
    max_life = settings.get("max_lifetime_minutes", current.get("max_lifetime_minutes"))
    clean_settings["max_lifetime_minutes"] = get_valid_max_lifetime(max_life)
    clean_settings["season_theme"] = clean_choice(settings.get("season_theme", current.get("season_theme", "")))
    sky = settings.get("sky_enabled", current.get("sky_enabled"))
    clean_settings["sky_enabled"] = sky if isinstance(sky, bool) else None
    # Réglages des comptes absents de `settings` (autre formulaire) : valeur actuelle.
    clean_settings.update(clean_account_settings({key: settings.get(key, current.get(key)) for key in ACCOUNT_KEYS}))
    clean_settings.update(clean_absent_settings({key: settings.get(key, current.get(key)) for key in ABSENT_KEYS}))
    clean_settings.update(clean_moderation_settings({key: settings.get(key, current.get(key)) for key in MODERATION_KEYS}))
    clean_settings.update(clean_album_settings({key: settings.get(key, current.get(key)) for key in ALBUM_KEYS}))

    save_json(SETTINGS_FILENAME, clean_settings)

    return clean_settings


ALBUM_KEYS = ("albums_enabled", "albums_per_member", "album_max_photos", "album_max_mb", "album_guest_per_hour",
              "album_guestbook_per_hour")


def clean_album_settings(source: dict) -> dict:
    enabled = source.get("albums_enabled")
    d = DEFAULT_SETTINGS
    return {
        "albums_enabled": True if enabled is None else bool(enabled),
        "albums_per_member": _bounded_int(source.get("albums_per_member"), d["albums_per_member"], 0, 200),
        "album_max_photos": _bounded_int(source.get("album_max_photos"), d["album_max_photos"], 1, 5000),
        "album_max_mb": _bounded_int(source.get("album_max_mb"), d["album_max_mb"], 10, 100000),
        "album_guest_per_hour": _bounded_int(source.get("album_guest_per_hour"), d["album_guest_per_hour"], 1, 10000),
        "album_guestbook_per_hour": _bounded_int(source.get("album_guestbook_per_hour"), d["album_guestbook_per_hour"], 1, 1000),
    }


MODERATION_KEYS = ("member_strikes_max", "auto_block_rejections", "auto_block_hours")


def clean_moderation_settings(source: dict) -> dict:
    def _opt(key, low, high):
        value = source.get(key)
        if value in (None, ""):
            return None
        try:
            value = int(value)
        except (TypeError, ValueError):
            return None
        return value if low <= value <= high else None
    strikes = _opt("member_strikes_max", 0, 50)
    return {
        "member_strikes_max": DEFAULT_SETTINGS["member_strikes_max"] if strikes is None else strikes,
        "auto_block_rejections": _opt("auto_block_rejections", 0, 100),
        "auto_block_hours": _opt("auto_block_hours", 1, 24 * 90),
    }


ABSENT_KEYS = ("admin_absent_mode", "admin_absent_after_minutes", "admin_absent_members")
ABSENT_DELAY_CHOICES = (5, 10, 15, 30, 60, 120)


def clean_absent_settings(source: dict) -> dict:
    delay = _bounded_int(source.get("admin_absent_after_minutes"), DEFAULT_SETTINGS["admin_absent_after_minutes"], 1, 1440)
    if delay not in ABSENT_DELAY_CHOICES:
        delay = DEFAULT_SETTINGS["admin_absent_after_minutes"]
    mode, members = source.get("admin_absent_mode"), source.get("admin_absent_members")
    return {
        "admin_absent_mode": True if mode is None else bool(mode),
        "admin_absent_after_minutes": delay,
        "admin_absent_members": True if members is None else bool(members),
    }


NSFW_KEYS = ("nsfw_auto_moderation", "nsfw_review_threshold", "nsfw_block_threshold", "nsfw_tiling", "nsfw_classes",
             "nsfw_member_review_threshold", "nsfw_member_block_threshold", "nsfw_member_classes", "nsfw_member_reject_direct")


def get_valid_nsfw_threshold(value):
    """Seuil NudeNet entre 0,05 et 1 (arrondi à 2 décimales) ; None si absent ou invalide."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(str(value).strip().replace(",", "."))
    except (TypeError, ValueError):
        return None
    if number != number or number < NSFW_MIN_THRESHOLD or number > NSFW_MAX_THRESHOLD:
        return None
    return round(number, 2)


def get_valid_nsfw_classes(value):
    """Liste triée de parties NudeNet valides (liste ou texte « A,B »). None si vide ou invalide."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        value = value.replace(";", ",").replace(" ", ",").split(",")
    try:
        names = {str(item).strip().upper() for item in value}
    except TypeError:
        return None
    valid = sorted(names & set(NSFW_CLASS_NAMES))
    return valid or None


def _clean_nsfw_settings(source: dict) -> dict:
    enabled = source.get("nsfw_auto_moderation")
    return {
        "nsfw_auto_moderation": None if enabled is None else bool(enabled),
        "nsfw_review_threshold": get_valid_nsfw_threshold(source.get("nsfw_review_threshold")),
        "nsfw_block_threshold": get_valid_nsfw_threshold(source.get("nsfw_block_threshold")),
        "nsfw_tiling": bool(source.get("nsfw_tiling", True)),
        "nsfw_classes": get_valid_nsfw_classes(source.get("nsfw_classes")),
        # Filtre des membres (None = comme d'habitude : seuils des visiteurs, nudité explicite seulement)
        "nsfw_member_review_threshold": get_valid_nsfw_threshold(source.get("nsfw_member_review_threshold")),
        "nsfw_member_block_threshold": get_valid_nsfw_threshold(source.get("nsfw_member_block_threshold")),
        "nsfw_member_classes": get_valid_nsfw_classes(source.get("nsfw_member_classes")),
        "nsfw_member_reject_direct": bool(source.get("nsfw_member_reject_direct", False)),
    }


def _bounded_int(value, default: int, low: int, high: int) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(value, high))


def clean_account_settings(source: dict) -> dict:
    guest_life = source.get("guest_max_lifetime_minutes")
    try:
        guest_life = int(guest_life)
    except (TypeError, ValueError):
        guest_life = DEFAULT_SETTINGS["guest_max_lifetime_minutes"]
    if guest_life not in GUEST_MAX_LIFETIME_CHOICES:
        guest_life = DEFAULT_SETTINGS["guest_max_lifetime_minutes"]
    enabled = source.get("accounts_enabled")
    return {
        "accounts_enabled": True if enabled is None else bool(enabled),
        "guest_max_lifetime_minutes": guest_life,
        "guest_max_upload_size_mb": _bounded_int(source.get("guest_max_upload_size_mb"), DEFAULT_SETTINGS["guest_max_upload_size_mb"], 1, 500),
        "guest_uploads_per_hour": _bounded_int(source.get("guest_uploads_per_hour"), DEFAULT_SETTINGS["guest_uploads_per_hour"], 0, 10000),
        "member_uploads_per_hour": _bounded_int(source.get("member_uploads_per_hour"), DEFAULT_SETTINGS["member_uploads_per_hour"], 0, 10000),
        "guest_pass_per_hour": _bounded_int(source.get("guest_pass_per_hour"), DEFAULT_SETTINGS["guest_pass_per_hour"], 0, 100),
        "guest_pass_max_lifetime_minutes": _pass_life(source.get("guest_pass_max_lifetime_minutes")),
        "guest_pass_max_upload_size_mb": _bounded_int(source.get("guest_pass_max_upload_size_mb"), DEFAULT_SETTINGS["guest_pass_max_upload_size_mb"], 1, 500),
    }


def _pass_life(value) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return DEFAULT_SETTINGS["guest_pass_max_lifetime_minutes"]
    return value if value in MAX_LIFETIME_CHOICES else DEFAULT_SETTINGS["guest_pass_max_lifetime_minutes"]


def _member() -> bool:
    """Membre connecté (ou admin), ou visiteur à qui un envoi « options avancées » vient d'être
    accordé : il a droit aux limites des comptes pour cette requête."""
    try:
        from pixshare.services.guest_pass_service import features_unlocked
        return features_unlocked()
    except Exception:
        return False


def get_valid_max_upload_size_mb(value) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        value = DEFAULT_SETTINGS["max_upload_size_mb"]
    return max(1, min(value, 500))


def get_valid_lifetime(value) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return DEFAULT_SETTINGS["default_lifetime_minutes"]

    if value not in ALLOWED_LIFETIMES:
        return DEFAULT_SETTINGS["default_lifetime_minutes"]
    return value


def get_valid_thumbnail_retention_hours(value) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        value = DEFAULT_SETTINGS["thumbnail_retention_hours"]
    return max(0, min(value, 48))


def upload_service_enabled() -> bool:
    return bool(load_settings().get("upload_service_enabled", True))


def clean_support_url(value) -> str:
    """Lien de soutien : seulement une vraie adresse web en https (sinon vide)."""
    from urllib.parse import urlparse
    value = str(value or "").strip()[:300]
    if not value:
        return ""
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc or " " in value:
        return ""
    return value


DEFAULT_SUPPORT_URL = "https://ko-fi.com/stybleu"


# Fréquence du petit avion « Soutenez PixShare » : (heures, libellé), au plus une fois par période et par visiteur.
PLANE_FREQUENCIES = ((0, "À chaque page (pour tester)"), (1, "Au plus une fois par heure"), (6, "Au plus toutes les 6 heures"),
                     (24, "Une fois par jour"), (72, "Tous les 3 jours"), (168, "Une fois par semaine"))


def get_plane_hours(value) -> int:
    try:
        hours = int(value)
    except (TypeError, ValueError):
        return 24
    return hours if hours in {h for h, _label in PLANE_FREQUENCIES} else 24


def get_support_url() -> str:
    """Réglage de l'admin, sinon variable SUPPORT_URL de Render, sinon la page Ko-fi de PixShare."""
    import os
    return (clean_support_url(load_settings().get("support_url")) or clean_support_url(os.environ.get("SUPPORT_URL"))
            or DEFAULT_SUPPORT_URL)


def get_valid_max_lifetime(value):
    """Maximum choisi dans l'admin ; None s'il n'y en a pas (ou s'il est invalide)."""
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    return value if value in MAX_LIFETIME_CHOICES else None


def _who(member) -> tuple[bool, dict]:
    """(membre ?, formule du compte). member : None = la personne connectée, un compte, ou True/False."""
    from pixshare.services.account_service import active_plan
    if isinstance(member, dict):
        return True, active_plan(member)
    if member is None:
        try:
            from pixshare.services.account_service import current_account
            account = current_account()
        except Exception:
            account = None
        if account:
            return True, active_plan(account)
        return _member(), {}
    return bool(member), {}


def get_max_lifetime(member=None) -> int:
    """Durée maximale d'hébergement en minutes. Membres : réglage de l'admin, sinon
    variable MAX_LIFETIME_MIN de Render, sinon 1 an. Visiteurs sans compte : leur
    propre maximum (2 heures par défaut), jamais plus que celui des membres.
    Un compte avec une formule personnalisée a sa propre durée."""
    member_max = get_member_max_lifetime()
    member, plan = _who(member)
    if plan.get("life"):
        return int(plan["life"])
    if member and _guest_pass_only():
        return get_guest_pass_max_lifetime()
    if member:
        return member_max
    return min(member_max, int(load_settings().get("guest_max_lifetime_minutes") or 120))


def _guest_pass_only() -> bool:
    """Visiteur sans compte qui utilise les options avancées (pas un vrai membre)."""
    try:
        from pixshare.services.account_service import is_member
        from pixshare.services.guest_pass_service import active
        return active() and not is_member()
    except Exception:
        return False


def get_guest_pass_max_upload_size_mb() -> int:
    """Taille maximale des envois « options avancées » sans compte (30 Mo par défaut),
    jamais plus que celle des membres ni moins que celle des visiteurs."""
    s = load_settings()
    member_max = int(s.get("max_upload_size_mb", DEFAULT_SETTINGS["max_upload_size_mb"]))
    guest_max = min(member_max, int(s.get("guest_max_upload_size_mb") or 10))
    try:
        chosen = int(s.get("guest_pass_max_upload_size_mb") or DEFAULT_SETTINGS["guest_pass_max_upload_size_mb"])
    except (TypeError, ValueError):
        chosen = DEFAULT_SETTINGS["guest_pass_max_upload_size_mb"]
    return max(guest_max, min(member_max, chosen))


def get_guest_pass_max_lifetime() -> int:
    """Durée maximale des envois « options avancées » sans compte (24 heures par défaut),
    jamais plus que celle des membres ni moins que celle des visiteurs."""
    member_max = get_member_max_lifetime()
    guest_max = min(member_max, int(load_settings().get("guest_max_lifetime_minutes") or 120))
    chosen = _pass_life(load_settings().get("guest_pass_max_lifetime_minutes"))
    return max(guest_max, min(member_max, chosen))


def get_member_max_lifetime() -> int:
    chosen = load_settings().get("max_lifetime_minutes")
    if chosen:
        return int(chosen)
    from flask import current_app
    try:
        env_value = int(current_app.config.get("MAX_LIFETIME_MIN", 525600))
    except (TypeError, ValueError):
        env_value = 525600
    # On se cale sur la plus grande durée proposée qui ne dépasse pas la variable.
    fitting = [m for m in MAX_LIFETIME_CHOICES if m <= env_value]
    return fitting[-1] if fitting else MAX_LIFETIME_CHOICES[0]


def lifetime_label(minutes: int) -> str:
    """« 2 heures », « 1 an »… (libellé traduit des durées proposées)."""
    key = dict(LIFETIME_CHOICES).get(int(minutes))
    if key:
        from pixshare.services.translation_service import translate
        return translate(key)
    from pixshare.services.time_service import format_duration_minutes
    return format_duration_minutes(minutes)


def get_lifetime_choices(member=None) -> list[tuple[int, str]]:
    """Durées affichées aux visiteurs : toutes celles qui ne dépassent pas le maximum."""
    limit = get_max_lifetime(member)
    return [(minutes, key) for minutes, key in LIFETIME_CHOICES if minutes <= limit]


def get_default_lifetime() -> int:
    """Durée présélectionnée, jamais au-dessus du maximum."""
    value = int(load_settings().get("default_lifetime_minutes", DEFAULT_SETTINGS["default_lifetime_minutes"]))
    limit = get_max_lifetime()
    if value <= limit:
        return value
    return [m for m, _k in LIFETIME_CHOICES if m <= limit][-1]


def get_max_upload_size_mb(member=None) -> int:
    """Membres : taille maximale de l'admin. Visiteurs sans compte : la leur (10 Mo par défaut)."""
    settings = load_settings()
    member_max = int(settings.get("max_upload_size_mb", DEFAULT_SETTINGS["max_upload_size_mb"]))
    member, plan = _who(member)
    if plan.get("mb"):
        return int(plan["mb"])
    if member and _guest_pass_only():
        return get_guest_pass_max_upload_size_mb()
    if member:
        return member_max
    return min(member_max, int(settings.get("guest_max_upload_size_mb") or 10))


def get_uploads_per_hour(member=None) -> int:
    """Envois autorisés par heure (0 = pas de limite)."""
    settings = load_settings()
    member, plan = _who(member)
    if "per_hour" in plan:
        return int(plan["per_hour"])
    return int(settings.get("member_uploads_per_hour" if member else "guest_uploads_per_hour") or 0)


def plan_limits(account: dict) -> dict | None:
    """Formule personnalisée en vigueur d'un compte, prête à afficher (None s'il n'en a pas)."""
    from pixshare.services.account_service import active_plan
    plan = active_plan(account)
    if not plan:
        return None
    return {"name": plan.get("name") or "Formule personnalisée", "life": lifetime_label(get_max_lifetime(account)),
            "mb": get_max_upload_size_mb(account), "per_hour": get_uploads_per_hour(account),
            "until": plan.get("until", ""),
            "albums": plan.get("albums"), "album_mb": plan.get("album_mb")}


def limits_table() -> dict:
    """Limites sans compte et avec compte (accueil, inscription, page du compte)."""
    return {
        "guest": {"life": lifetime_label(get_max_lifetime(False)), "mb": get_max_upload_size_mb(False),
                  "per_hour": get_uploads_per_hour(False)},
        "member": {"life": lifetime_label(get_max_lifetime(True)), "mb": get_max_upload_size_mb(True),
                   "per_hour": get_uploads_per_hour(True)},
        "guest_pass": _guest_pass_per_hour(),
        "guest_pass_mb": get_guest_pass_max_upload_size_mb(),
        "guest_pass_life": lifetime_label(get_guest_pass_max_lifetime()),
        "absent_deletes_members": _absent_deletes_members(),
        "absent_mode": bool(load_settings().get("admin_absent_mode")),
        "albums": _album_limits_for_table(),
        "outfit": _outfit_rules(),
    }


# Maillot, sous-vêtements, torse nu : zones que NudeNet voit sur ces photos.
OUTFIT_CLASSES = {"FEMALE_BREAST_COVERED", "FEMALE_GENITALIA_COVERED", "BUTTOCKS_COVERED", "ANUS_COVERED",
                  "MALE_BREAST_EXPOSED", "BELLY_EXPOSED"}


def _outfit_rules() -> dict | None:
    """Ces photos sont-elles surveillées par le filtre, pour les visiteurs et pour les membres ?"""
    try:
        from pixshare.services.nsfw_service import effective_settings
        cfg = effective_settings()
    except Exception:
        return None
    if not (cfg.get("enabled") and cfg.get("pending_images")):
        return None
    return {"guest": bool(OUTFIT_CLASSES & set(cfg["classes"])),
            "member": bool(OUTFIT_CLASSES & set(cfg["member"]["classes"]))}


def _guest_pass_per_hour() -> int:
    try:
        return max(0, int(load_settings().get("guest_pass_per_hour") or 0))
    except (TypeError, ValueError):
        return 0


def _album_limits_for_table() -> dict | None:
    s = load_settings()
    if not s.get("albums_enabled") or not s.get("albums_per_member"):
        return None
    return {"count": s["albums_per_member"], "photos": s["album_max_photos"], "mb": s["album_max_mb"]}


def _absent_deletes_members() -> bool:
    s = load_settings()
    return bool(s.get("admin_absent_mode")) and bool(s.get("admin_absent_members"))


def accounts_enabled() -> bool:
    return bool(load_settings().get("accounts_enabled", True))


def get_max_upload_size_bytes() -> int:
    return get_max_upload_size_mb() * 1024 * 1024


def permanent_files_enabled() -> bool:
    # Option retirée : sans disque persistant, rien ne survit à un déploiement.
    return False


def get_thumbnail_retention_hours() -> int:
    return int(load_settings().get("thumbnail_retention_hours", DEFAULT_SETTINGS["thumbnail_retention_hours"]))


def thumbnails_enabled() -> bool:
    return bool(load_settings().get("keep_thumbnails", DEFAULT_SETTINGS["keep_thumbnails"]))
