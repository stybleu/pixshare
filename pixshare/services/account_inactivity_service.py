"""Compte inutilisé pendant 6 mois : fermé, avec ses photos, ses vidéos et ses albums.

Activité = connexion, visite du site avec le compte connecté, envoi d'un fichier, extension du navigateur
(voir account_service.last_activity). Le membre est prévenu par mail un mois avant la fermeture, puis chaque
semaine ; il lui suffit de se connecter pour garder son compte. Jamais de fermeture sans un premier mail parti
au moins un mois avant (si le mail ne part pas, la fermeture attend). Les comptes suspendus et ceux qui ont une
formule en cours ne sont pas concernés. Rien n'est compté avant la mise en place de la règle.
"""
import logging
import time
from datetime import timedelta

from flask import url_for

from . import account_service as accounts
from .json_services import _json_lock, _json_path, _read_json_file, _write_json_file, save_json
from .time_service import parse_dt, utcnow

_log = logging.getLogger(__name__)

IDLE_DAYS = 183               # environ 6 mois sans activité : le compte est fermé
WARN_DAYS = 30                # premier mail un mois avant la fermeture
REMIND_EVERY_DAYS = 7         # puis un rappel chaque semaine
PER_RUN = 10                  # mails au plus à chaque passage
_EVERY = 3600.0               # vérification au plus une fois par heure (par worker)
_last_check = 0.0
RULE_FILE = "account_inactive_rule.json"
_MONTHS = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
           "novembre", "décembre")


def _day_fr(dt) -> str:
    from zoneinfo import ZoneInfo
    local = dt.astimezone(ZoneInfo("Europe/Paris"))
    return f"{local.day} {_MONTHS[local.month - 1]} {local.year}"


def _rule_since():
    """Date de mise en place de la règle : aucun compte n'est fermé moins de 6 mois après."""
    path = _json_path(RULE_FILE)
    data = _read_json_file(path, {})
    since = parse_dt(str((data or {}).get("since") or "")) if isinstance(data, dict) else None
    if not since or since.year < 2000:
        since = utcnow()
        with _json_lock:
            _write_json_file(path, {"since": since.isoformat(timespec="seconds")})
    return since


def _concerned(rec) -> bool:
    return (isinstance(rec, dict) and rec.get("status") == "active" and bool(rec.get("confirmed_at"))
            and bool(rec.get("email")) and not accounts.active_plan(rec))


def _last(rec: dict, since):
    """Dernière activité du compte (au plus tôt : sa création, sa confirmation, la mise en place de la règle)."""
    moments = [parse_dt(accounts.last_activity(rec)[0]), parse_dt(str(rec.get("confirmed_at") or "")),
               parse_dt(str(rec.get("created_at") or "")), since]
    return max(moments)


def closing_dates() -> dict:
    """Pour l'admin : {compte: date de fermeture prévue (ISO)} des comptes déjà prévenus."""
    since = _rule_since()
    with _json_lock:
        items = list(accounts._load()["accounts"].items())
    out = {}
    for aid, rec in items:
        if _concerned(rec) and rec.get("close_warned_for") == _last(rec, since).isoformat(timespec="seconds"):
            out[aid] = str(rec.get("close_on") or "")
    return out


def run(force: bool = False) -> int:
    """Prévient les comptes qui approchent des 6 mois sans activité et ferme ceux dont la date est passée.
    Renvoie le nombre de comptes fermés."""
    global _last_check
    if not force and time.monotonic() - _last_check < _EVERY:
        return 0
    try:
        keep_link = url_for("account.login", _external=True)
        site_link = url_for("public.index", _external=True)
    except Exception:
        return 0                                      # pas de requête en cours : au prochain passage
    _last_check = time.monotonic()
    now, since = utcnow(), _rule_since()
    stamp = now.isoformat(timespec="seconds")
    to_close, to_warn, changed = [], [], False
    with _json_lock:                                  # décision et « réservation » d'un coup : pas de mail en double
        data = accounts._load()
        for aid, rec in data["accounts"].items():
            if not _concerned(rec):
                continue
            last = _last(rec, since)
            key = last.isoformat(timespec="seconds")
            close_on = parse_dt(str(rec.get("close_on") or ""))
            if rec.get("close_warned_for") and (rec.get("close_warned_for") != key or close_on.year < 2000):
                for field in ("close_warned_for", "close_on", "close_reminded_at", "close_started_at"):
                    rec.pop(field, None)              # revenu entre-temps : le compte reste, on oublie l'avertissement
                changed = True
            if rec.get("close_warned_for") == key:
                if now >= close_on:
                    if now - parse_dt(str(rec.get("close_started_at") or "")) >= timedelta(hours=1):
                        rec["close_started_at"] = stamp
                        to_close.append((aid, dict(rec)))
                elif (now - parse_dt(str(rec.get("close_reminded_at") or "")) >= timedelta(days=REMIND_EVERY_DAYS)
                      and len(to_warn) < PER_RUN):
                    to_warn.append((aid, dict(rec), last, close_on, False, rec.get("close_reminded_at")))
                    rec["close_reminded_at"] = stamp
            elif now - last >= timedelta(days=IDLE_DAYS - WARN_DAYS) and len(to_warn) < PER_RUN:
                close_on = max(last + timedelta(days=IDLE_DAYS), now + timedelta(days=WARN_DAYS))
                to_warn.append((aid, dict(rec), last, close_on, True, None))
                rec.update(close_warned_for=key, close_on=close_on.isoformat(timespec="seconds"), close_reminded_at=stamp)
        if to_close or to_warn or changed:
            save_json(accounts.ACCOUNTS_FILE, data)

    failed = []
    for aid, rec, last, close_on, first, previous in to_warn:
        months = max(1, (now - last).days // 30)
        left = max(1, -(-(close_on - now).total_seconds() // 86400))
        text = ("Bonjour,\n\n"
                f"Votre compte PixShare n'a pas été utilisé depuis plus de {months} mois.\n\n"
                f"Sans connexion de votre part, il sera fermé le {_day_fr(close_on)} "
                f"(dans {int(left)} jour{'s' if left > 1 else ''}) : le compte, votre adresse e-mail, vos photos, "
                "vos vidéos et vos albums seront alors supprimés définitivement.\n\n"
                "Pour le garder, il suffit de vous connecter, ou d'ouvrir PixShare sur un appareil où vous êtes "
                "déjà connecté, avant cette date."
                + ("" if first else "\n\nVous recevez ce rappel une fois par semaine jusqu'à la fermeture."))
        subject = (f"PixShare : votre compte sera fermé le {_day_fr(close_on)}" if first
                   else f"PixShare : rappel, votre compte sera fermé le {_day_fr(close_on)}")
        try:
            ok = accounts._send(rec, subject, text, "Garder mon compte", keep_link)
        except Exception:
            _log.exception("Mail de fermeture de compte non envoyé")
            ok = False
        if not ok:
            failed.append((aid, first, previous))
    if failed:                                        # mail pas parti : on réessaiera, et pas de fermeture sans lui
        with _json_lock:
            data = accounts._load()
            for aid, first, previous in failed:
                rec = data["accounts"].get(aid)
                if not rec or rec.get("close_reminded_at") != stamp:
                    continue
                if first:
                    for field in ("close_warned_for", "close_on", "close_reminded_at"):
                        rec.pop(field, None)
                elif previous:
                    rec["close_reminded_at"] = previous
                else:
                    rec.pop("close_reminded_at", None)
            save_json(accounts.ACCOUNTS_FILE, data)

    closed = 0
    for aid, rec in to_close:
        if not accounts.get_account(aid):
            continue
        try:
            accounts.delete_account(aid)
            closed += 1
        except Exception:
            _log.exception("Compte inutilisé non fermé")
            continue
        try:
            accounts._send(rec, "PixShare : votre compte a été fermé",
                           "Bonjour,\n\nComme annoncé, votre compte PixShare, inutilisé depuis 6 mois, a été fermé : "
                           "le compte, votre adresse e-mail, vos photos, vos vidéos et vos albums ont été supprimés.\n\n"
                           "Vous pouvez créer un nouveau compte gratuit à tout moment.",
                           "Aller sur PixShare", site_link)
        except Exception:
            _log.exception("Mail de compte fermé non envoyé")
    return closed
