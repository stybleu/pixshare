"""Mail automatique aux membres quand les CGU changent (rien pour les visiteurs sans compte).

Pour une prochaine mise à jour des CGU : changer CGU_VERSION (la date affichée sur la page) et CHANGES.
Chaque compte actif et confirmé reçoit le mail une seule fois ; les comptes créés depuis ont déjà
accepté les nouvelles CGU à l'inscription et ne le reçoivent pas.
"""
import logging
from datetime import timedelta

from flask import url_for

from .account_service import ACCOUNTS_FILE, _load, _send
from .json_services import _json_lock, save_json
from .time_service import parse_dt, utcnow

_log = logging.getLogger(__name__)

CGU_VERSION = "2026-12-11"
CGU_DATE_FR = "11 décembre 2026"
CHANGES = [
    "Une photo ou une vidéo que personne ne regarde pendant 30 jours est maintenant supprimée, même si sa durée "
    "n'est pas terminée. Vous êtes prévenu par mail 5 jours avant, et il suffit d'ouvrir le fichier pour le garder.",
]
PER_RUN = 10                  # mails envoyés à chaque passage (un passage par minute au plus)
RETRY_AFTER = timedelta(hours=6)


def _needs_notice(rec: dict, now) -> bool:
    if not isinstance(rec, dict) or rec.get("status") != "active" or not rec.get("confirmed_at") or not rec.get("email"):
        return False
    if rec.get("cgu_notified") == CGU_VERSION:
        return False
    if parse_dt(str(rec.get("created_at") or "")).date().isoformat() >= CGU_VERSION:
        return False                                  # inscrit après : il a accepté ces CGU-là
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
    text = (f"Bonjour,\n\nLes conditions d'utilisation de PixShare ont été mises à jour le {CGU_DATE_FR}. Ce qui change :\n\n"
            + "\n\n".join(f"• {change}" for change in CHANGES)
            + "\n\nVous n'avez rien à faire. Si ces nouvelles conditions ne vous conviennent pas, vous pouvez supprimer "
              "votre compte à tout moment depuis la page « Mon compte ».")
    for aid, rec in batch:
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
