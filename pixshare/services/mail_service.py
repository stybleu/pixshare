"""Envoi des mails du site (admin : mail de test, changement d'appareil, place disque ; comptes).

Aucun mail n'est envoyé pour les images « à vérifier » : elles attendent dans l'admin.

Réglé par des variables d'environnement (Render) : MAIL_SMTP_HOST, MAIL_SMTP_USER, MAIL_SMTP_PASS,
MAIL_TO (destinataire), et en option MAIL_SMTP_PORT (587 par défaut ; 465 = SSL), MAIL_FROM, MAIL_SITE_URL.
L'envoi ne bloque jamais la modération : en cas d'échec, on écrit seulement un avertissement dans les logs.

Mails des comptes (confirmation, mot de passe oublié) : envoyés aux membres avec les mêmes réglages,
ou avec une autre boîte si ACCOUNT_MAIL_SMTP_HOST est défini (ACCOUNT_MAIL_SMTP_USER, ACCOUNT_MAIL_SMTP_PASS,
ACCOUNT_MAIL_SMTP_PORT, ACCOUNT_MAIL_FROM). L'adresse d'envoi est visible par les membres.
"""
from __future__ import annotations

import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

from flask import current_app


_log = logging.getLogger(__name__)

def _cfg(prefix: str = "MAIL_") -> dict:
    env = os.environ
    try:
        port = int(env.get(prefix + "SMTP_PORT") or 587)
    except ValueError:
        port = 587
    user = (env.get(prefix + "SMTP_USER") or "").strip()
    to = (env.get("MAIL_TO") or "").strip()
    return {
        "host": (env.get(prefix + "SMTP_HOST") or "").strip(),
        "port": port,
        "user": user,
        "password": env.get(prefix + "SMTP_PASS") or "",
        "to": to,
        "sender": (env.get(prefix + "FROM") or "").strip() or user or (to if prefix == "MAIL_" else ""),
        "site": (env.get("MAIL_SITE_URL") or "https://pixshare.fr").strip().rstrip("/"),
    }


def mail_configured() -> bool:
    cfg = _cfg()
    return bool(cfg["host"] and cfg["to"])


def _account_cfg() -> dict:
    return _cfg("ACCOUNT_MAIL_") if (os.environ.get("ACCOUNT_MAIL_SMTP_HOST") or "").strip() else _cfg()


def account_mail_configured() -> bool:
    cfg = _account_cfg()
    return bool(cfg["host"] and cfg["sender"])


def send_account_mail(to: str, subject: str, body: str, html: str | None = None) -> tuple[bool, str]:
    """Mail à un membre (confirmation, mot de passe oublié)."""
    cfg = _account_cfg()
    if not (cfg["host"] and cfg["sender"]):
        return False, "envoi de mails non configuré"
    return send_mail_now(subject, body, html=html, cfg=dict(cfg, to=to))


def send_mail_now(subject: str, body: str, html: str | None = None, images: dict | None = None,
                  cfg: dict | None = None) -> tuple[bool, str]:
    """Envoie un mail tout de suite (texte, et HTML avec images intégrées si fourni). Renvoie (réussi, erreur)."""
    cfg = cfg or _cfg()
    if not (cfg["host"] and cfg["to"]):
        return False, "variables MAIL_SMTP_HOST et MAIL_TO manquantes"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["sender"]
    msg["To"] = cfg["to"]
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
        html_part = msg.get_payload()[-1]
        for cid, data in (images or {}).items():
            html_part.add_related(data, "image", "jpeg", cid=f"<{cid}>")
    try:
        context = ssl.create_default_context()
        if cfg["port"] == 465:
            server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=15, context=context)
        else:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=15)
        with server:
            if cfg["port"] != 465:
                server.starttls(context=context)
            if cfg["user"]:
                server.login(cfg["user"], cfg["password"])
            server.send_message(msg)
        return True, ""
    except Exception as exc:
        _log.warning("Envoi du mail impossible: %s: %s", type(exc).__name__, exc)
        return False, f"{type(exc).__name__}: {exc}"[:200]
