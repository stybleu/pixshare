"""Mail automatique aux membres quand les CGU changent (rien pour les visiteurs sans compte).

Pour une prochaine mise à jour des CGU : ajouter dans CHANGES la date de la mise à jour (celle affichée sur
la page) avec ce qui change. Chaque compte actif et confirmé reçoit le mail une seule fois par mise à jour, avec
seulement les changements qu'il ne connaît pas encore ; les comptes créés depuis ont déjà accepté les nouvelles
CGU à l'inscription et ne le reçoivent pas.
"""
import logging
from datetime import timedelta

from flask import url_for

from .account_service import ACCOUNTS_FILE, _load, _send
from .json_services import _json_lock, save_json
from .time_service import parse_dt, utcnow

_log = logging.getLogger(__name__)

CHANGES = {                   # date de la mise à jour : ce qui change (la plus récente en dernier)
    "2026-12-11": [
        "Une photo ou une vidéo que personne ne regarde pendant 30 jours est maintenant supprimée, même si sa durée "
        "n'est pas terminée. Vous êtes prévenu par mail 5 jours avant, et il suffit d'ouvrir le fichier pour le garder.",
    ],
    "2026-12-12": [
        "Un compte inutilisé pendant 6 mois (aucune connexion, aucune visite du site avec le compte connecté, aucun "
        "envoi) est maintenant fermé, avec ses photos, ses vidéos et ses albums. Vous êtes prévenu par mail un mois "
        "avant, puis chaque semaine, et il suffit de vous connecter pour garder votre compte.",
    ],
}
CGU_VERSION = max(CHANGES)
_MONTHS = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
           "novembre", "décembre")
CGU_DATE_FR = f"{int(CGU_VERSION[8:])} {_MONTHS[int(CGU_VERSION[5:7]) - 1]} {CGU_VERSION[:4]}"
PER_RUN = 10                  # mails envoyés à chaque passage (un passage par minute au plus)
RETRY_AFTER = timedelta(hours=6)


def _unknown_changes(rec: dict) -> list:
    """Changements que ce membre ne connaît pas encore : arrivés après son dernier mail et après son inscription
    (à l'inscription, il a accepté les CGU de ce jour-là)."""
    known = max(str(rec.get("cgu_notified") or ""), parse_dt(str(rec.get("created_at") or "")).date().isoformat())
    return [change for version in sorted(CHANGES) if version > known for change in CHANGES[version]]


def _needs_notice(rec: dict, now) -> bool:
    if not isinstance(rec, dict) or rec.get("status") != "active" or not rec.get("confirmed_at") or not rec.get("email"):
        return False
    if not _unknown_changes(rec):
        return False
    tried = parse_dt(str(rec.get("cgu_notice_tried_at") or ""))
    return now - tried >= RETRY_AFTER


def progress() -> dict:
    """Pour la page Comptes de l'admin : combien de membres ont été prévenus."""
    with _json_lock:
        accounts = _load()["accounts"]
    concerned = [r for r in accounts.values() if isinstance(r, dict) and r.get("status") == "active" and r.get("confirmed_at")
                 and parse_dt(str(r.get("created_at") or "")).date().isoformat() < CGU_VERSION]
    return {"version": CGU_DATE_FR, "done": sum(1 for r in concerned if r.get("cgu_notified") == CGU_VERSION),
            "total": len(concerned)}


def send_pending() -> int:
    """Envoie le mail aux membres pas encore prévenus (PER_RUN à la fois). Renvoie le nombre de mails partis."""
    now = utcnow()
    try:
        cgu_link = url_for("public.cgu", _external=True)
    except Exception:
        return 0                                      # pas de requête en cours : au prochain passage
    with _json_lock:                                  # on « réserve » les comptes pour ne pas envoyer deux fois
        data = _load()
        batch = [(aid, dict(rec)) for aid, rec in data["accounts"].items() if _needs_notice(rec, now)][:PER_RUN]
        for aid, _rec in batch:
            data["accounts"][aid]["cgu_notice_tried_at"] = now.isoformat(timespec="seconds")
        if batch:
            save_json(ACCOUNTS_FILE, data)
    sent = []
    for aid, rec in batch:
        text = (f"Bonjour,\n\nLes conditions d'utilisation de PixShare ont été mises à jour le {CGU_DATE_FR}. Ce qui change :\n\n"
                + "\n\n".join(f"• {change}" for change in _unknown_changes(rec))
                + "\n\nVous n'avez rien à faire. Si ces nouvelles conditions ne vous conviennent pas, vous pouvez supprimer "
                  "votre compte à tout moment depuis la page « Mon compte ».")
        try:
            if _send(rec, "PixShare : nos conditions d'utilisation évoluent", text, "Lire les conditions", cgu_link):
                sent.append(aid)
        except Exception:
            _log.exception("Mail des nouvelles CGU non envoyé")
    if sent:
        with _json_lock:
            data = _load()
            for aid in sent:
                if aid in data["accounts"]:
                    data["accounts"][aid]["cgu_notified"] = CGU_VERSION
            save_json(ACCOUNTS_FILE, data)
    return len(sent)
