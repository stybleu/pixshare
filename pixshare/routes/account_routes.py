"""Pages des comptes : inscription, connexion, mot de passe oublié, page « Mon compte »,
aperçu privé des images pour leur propriétaire et remplacement d'une image en gardant son lien."""
from __future__ import annotations

import io

import os
import time

from flask import (Blueprint, abort, current_app, flash, make_response, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.utils import secure_filename

from pixshare.security.csrf import validate_csrf
from pixshare.services import account_service as accounts
from pixshare.services import device_service
from pixshare.services.auth_service import is_admin, is_locked, register_fail, reset_fail
from pixshare.services.file_service import (
    FileTooLargeError,
    allowed_file,
    pdf_allowed,
    attach_guest_cookie,
    claim_device_files,
    get_guest_token,
    is_owner,
    medium_path,
    replace_file,
    set_photo_filter,
    FilterError,
    CONTENT_ERROR_MESSAGE,
    FileContentError,
    requires_image_moderation,
)
from pixshare.services.image_ban_service import BannedImageError
from pixshare.services.json_services import load_blocked, load_db
from pixshare.services.request_service import get_client_ip
from pixshare.services.settings_service import (
    accounts_enabled,
    get_max_upload_size_bytes,
    get_max_upload_size_mb,
    get_uploads_per_hour,
    limits_table,
    plan_limits,
    upload_service_enabled,
)
from pixshare.services.system_service import has_room_for
from pixshare.services.turnstile_service import turnstile_ok
from pixshare.services.upload_limit_service import check_upload_rate, limit_message

account_bp = Blueprint("account", __name__)

SIGNUPS_PER_DAY = 5      # créations de compte par IP et par jour
MAILS_PER_HOUR = 5       # renvois de confirmation / mots de passe oubliés par IP et par heure
LOGIN_FAILS = 8          # essais ratés avant un blocage temporaire (par IP)
EMAIL_LOGIN_FAILS = 20   # essais ratés avant un blocage temporaire (par adresse)
SENT_MESSAGE = "C'est envoyé ! Regardez votre boîte mail (et les spams) : le lien est valable 48 heures."


def _rate_ok(name: str, ip: str, limit: int, window: int) -> bool:
    now = time.time()
    buckets = current_app.extensions.setdefault(f"pixshare_{name}", {})
    recent = [t for t in buckets.get(ip or "?", []) if now - t < window]
    if len(recent) >= limit:
        buckets[ip or "?"] = recent
        return False
    recent.append(now)
    buckets[ip or "?"] = recent
    if len(buckets) > 5000:
        for key in [k for k, v in buckets.items() if not v or now - v[-1] >= window]:
            buckets.pop(key, None)
    return True


def _blocked() -> bool:
    ip = get_client_ip()
    return bool(ip and ip in load_blocked())


def _page(template: str, **context):
    response = make_response(render_template(template, **context))
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Cache-Control"] = "private, no-store"
    return response


# ------------------------------------------------------------------ inscription

@account_bp.route("/inscription", methods=["GET", "POST"], endpoint="signup")
def signup():
    if accounts.current_account():
        return redirect(url_for("account.page"))
    if _blocked():
        abort(403)
    open_ = accounts_enabled() and accounts.mail_ready()
    email = ""
    if request.method == "POST" and open_:
        validate_csrf()
        ip = get_client_ip()
        email = (request.form.get("email") or "").strip()[:254]
        password = request.form.get("password") or ""
        if request.form.get("website"):  # champ piège invisible : seuls les robots le remplissent
            abort(400)
        if not turnstile_ok(request.form, ip):
            flash("Vérification anti-robot échouée : cochez la case puis réessayez.", "warning")
        elif request.form.get("accept_cgu") != "1":
            flash("Vous devez accepter les conditions d'utilisation pour créer un compte.", "warning")
        elif password != (request.form.get("password2") or ""):
            flash("Les deux mots de passe ne sont pas identiques.", "warning")
        else:
            try:
                accounts.normalize_email(email)
                accounts.check_password_rules(password, email)
                _check_enterprise_domain(email)
            except accounts.AccountError as exc:
                flash(str(exc), "warning")
            else:
                if not _rate_ok("signup", ip, SIGNUPS_PER_DAY, 86400):
                    flash("Trop de comptes créés depuis votre connexion aujourd'hui. Réessayez demain.", "warning")
                else:
                    rec, created = accounts.create_account(email, password)
                    sent = accounts.send_confirmation(rec) if created else accounts.send_already_registered(rec)
                    if not sent:
                        flash("Le mail n'a pas pu partir. Réessayez dans quelques minutes.", "danger")
                    else:
                        # Même message que l'adresse soit libre ou non : on ne révèle pas qui a un compte.
                        return _page("account_message.html", title="Vérifiez votre boîte mail", heading="Vérifiez votre boîte mail",
                                     text=SENT_MESSAGE)
    return _page("account_signup.html", title="Créer un compte", open_=open_, email=email,
                 accounts_on=accounts_enabled(), limits=limits_table(),
                 password_min=accounts.PASSWORD_MIN)


@account_bp.route("/inscription/confirmer/<token>", methods=["GET", "POST"], endpoint="confirm")
def confirm(token):
    rec, error = accounts.read_token("confirm", token)
    if not rec:
        return _page("account_message.html", title="Lien invalide", heading="Lien invalide", text=error), 400
    if request.method == "POST":
        # Clic sur le bouton : les messageries qui ouvrent les liens toutes seules ne confirment pas à la place.
        validate_csrf()
        rec = accounts.confirm_account(rec["id"])
        if rec.get("status") == "active":
            from pixshare.services.legal_log_service import COMPTE_CREATION, record as legal_record
            legal_record(COMPTE_CREATION, rec["id"], author=rec.get("email", ""))
            accounts.login(rec)
            get_guest_token()
            claimed = claim_device_files(rec["id"])
            flash("Adresse confirmée, votre compte est prêt ✅"
                  + (f" {claimed} envoi(s) faits depuis ce navigateur y ont été ajoutés." if claimed else ""), "success")
            return attach_guest_cookie(redirect(url_for("account.page")))
        flash("Adresse confirmée.", "success")
        return redirect(url_for("account.login"))
    return _page("account_confirm.html", title="Confirmer mon adresse", email=rec.get("email", ""),
                 already=bool(rec.get("confirmed_at")))


@account_bp.route("/inscription/renvoyer", methods=["GET", "POST"], endpoint="resend")
def resend():
    if request.method == "POST":
        validate_csrf()
        ip = get_client_ip()
        if not turnstile_ok(request.form, ip):
            flash("Vérification anti-robot échouée : cochez la case puis réessayez.", "warning")
        elif not _rate_ok("account_mail", ip, MAILS_PER_HOUR, 3600):
            flash("Trop de demandes. Réessayez dans une heure.", "warning")
        else:
            rec = accounts.find_by_email(request.form.get("email") or "")
            if rec and not rec.get("confirmed_at"):
                accounts.send_confirmation(rec)
            return _page("account_message.html", title="Vérifiez votre boîte mail", heading="Vérifiez votre boîte mail",
                         text="Si un compte attend une confirmation avec cette adresse, un nouveau lien vient de partir.")
    return _page("account_email_form.html", title="Renvoyer le mail de confirmation",
                 heading="Renvoyer le mail de confirmation", button="Renvoyer le lien",
                 action=url_for("account.resend"))


# ------------------------------------------------------------------ connexion

@account_bp.route("/connexion", methods=["GET", "POST"], endpoint="login")
def login():
    if accounts.current_account():
        return redirect(url_for("account.page"))
    email = ""
    status = 200
    if request.method == "POST":
        validate_csrf()
        ip = get_client_ip()
        email = (request.form.get("email") or "").strip()[:254]
        mail_key = "acctmail:" + accounts.email_key(email)
        from pixshare.services import account_log_service as journal
        if is_locked("acct:" + ip)[0] or is_locked(mail_key)[0]:
            target = accounts.find_by_email(email)
            if target:
                journal.record(target["id"], journal.LOCKED)
            flash("Trop d'essais ratés. Réessayez dans quelques minutes.", "danger")
            status = 429
        else:
            rec = accounts.authenticate(email, request.form.get("password") or "")
            if not rec:
                time.sleep(0.4)
                register_fail("acct:" + ip, max_failures=LOGIN_FAILS)
                register_fail(mail_key, max_failures=EMAIL_LOGIN_FAILS)
                target = accounts.find_by_email(email)
                if target:                                  # seulement pour un compte qui existe
                    journal.record(target["id"], journal.BAD_PASSWORD)
                flash("Adresse ou mot de passe incorrect.", "danger")
                status = 401
            elif not rec.get("confirmed_at"):
                flash("Confirmez d'abord votre adresse avec le lien reçu par mail.", "warning")
                return redirect(url_for("account.resend"))
            elif rec.get("status") != "active":
                journal.record(rec["id"], journal.SUSPENDED)
                flash("Ce compte est suspendu. Écrivez-nous via le formulaire de contact si vous pensez que c'est une erreur.", "danger")
                status = 403
            else:
                reset_fail("acct:" + ip)
                known = device_service.current_device_id(rec)
                if known or not accounts.mail_ready():
                    # Appareil déjà reconnu (ou envoi de mails en panne : on ne bloque pas les membres dehors).
                    return _finish_login(rec, known)
                ok, message = device_service.start_challenge(rec)
                if ok:
                    return redirect(url_for("account.verify", next=_safe_next()))
                flash(message, "warning")
                status = 429
    response = _page("account_login.html", title="Connexion", email=email, accounts_on=accounts_enabled())
    response.status_code = status
    return response


def _safe_next() -> str:
    target = request.args.get("next") or ""
    # « /\\site.com » ou un caractère invisible : les navigateurs en font « //site.com » (redirection piégée).
    if (not target.startswith("/") or target.startswith("//") or "\\" in target
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in target)):
        return ""
    return target


def _finish_login(rec: dict, device_id: str = ""):
    accounts.login(rec, device_id)
    get_guest_token()
    claimed = claim_device_files(rec["id"])
    flash("Connecté ✅" + (f" {claimed} envoi(s) de ce navigateur ajouté(s) à votre compte." if claimed else ""),
          "success")
    return attach_guest_cookie(redirect(_safe_next() or url_for("public.index")))


@account_bp.after_app_request
def _device_cookie(response):
    return device_service.set_cookie_if_needed(response)


@account_bp.route("/connexion/verification", methods=["GET", "POST"], endpoint="verify")
def verify():
    """Nouvel appareil : le code à 6 chiffres reçu par mail."""
    rec, _cid = device_service.pending()
    if not rec:
        flash("La vérification a expiré. Reconnectez-vous.", "warning")
        return redirect(url_for("account.login"))
    status = 200
    if request.method == "POST":
        validate_csrf()
        ok_rec, message = device_service.check_code(request.form.get("code") or "")
        if ok_rec:
            if ok_rec.get("status") != "active":
                flash("Ce compte est suspendu.", "danger")
                return redirect(url_for("account.login"))
            device_id = device_service.trust_current(ok_rec["id"])
            return _finish_login(ok_rec, device_id)
        flash(message, "danger")
        if not device_service.pending()[0]:
            return redirect(url_for("account.login"))
        status = 401
    response = _page("account_verify.html", title="Vérification", email=device_service.mask_email(rec.get("email", "")),
                     minutes=device_service.CODE_MINUTES, next=_safe_next())
    response.status_code = status
    return response


@account_bp.route("/connexion/verification/renvoyer", methods=["POST"], endpoint="verify_resend")
def verify_resend():
    validate_csrf()
    rec, _cid = device_service.pending()
    if not rec:
        return redirect(url_for("account.login"))
    ok, message = device_service.start_challenge(rec)
    flash("Nouveau code envoyé ✅" if ok else message, "success" if ok else "warning")
    return redirect(url_for("account.verify", next=_safe_next()))


@account_bp.route("/compte/pas-moi/<token>", methods=["GET", "POST"], endpoint="not_me")
def not_me(token):
    """Lien « Ce n'était pas moi » du mail de code : tout le monde est déconnecté, un lien de nouveau mot de passe part."""
    rec, error = accounts.read_token("notme", token)
    if not rec:
        return _page("account_message.html", title="Lien invalide", heading="Lien invalide", text=error), 400
    if request.method == "POST":
        validate_csrf()
        rec = accounts.lock_out_everyone(rec["id"])
        accounts.logout()
        session.pop(device_service.CHALLENGE_SESSION, None)
        sent = accounts.send_reset(rec)
        return _page("account_message.html", title="Compte protégé", heading="Votre compte est protégé ✅",
                     text="Tous les appareils sont déconnectés et ne sont plus reconnus. "
                          + ("Un lien pour choisir un nouveau mot de passe vient de partir dans votre boîte mail : "
                             "utilisez-le maintenant, car la personne connaît votre mot de passe actuel."
                             if sent else "Choisissez maintenant un nouveau mot de passe avec « Mot de passe oublié »."))
    return _page("account_not_me.html", title="Ce n'était pas moi", email=device_service.mask_email(rec.get("email", "")))


@account_bp.route("/deconnexion", methods=["POST"], endpoint="logout")
def logout():
    validate_csrf()
    accounts.logout()
    flash("Vous êtes déconnecté.", "info")
    return redirect(url_for("public.index"))


# ------------------------------------------------------------------ mot de passe oublié

@account_bp.route("/mot-de-passe-oublie", methods=["GET", "POST"], endpoint="forgot")
def forgot():
    if request.method == "POST":
        validate_csrf()
        ip = get_client_ip()
        if not turnstile_ok(request.form, ip):
            flash("Vérification anti-robot échouée : cochez la case puis réessayez.", "warning")
        elif not _rate_ok("account_mail", ip, MAILS_PER_HOUR, 3600):
            flash("Trop de demandes. Réessayez dans une heure.", "warning")
        else:
            rec = accounts.find_by_email(request.form.get("email") or "")
            if rec and rec.get("confirmed_at"):
                accounts.send_reset(rec)
            return _page("account_message.html", title="Vérifiez votre boîte mail", heading="Vérifiez votre boîte mail",
                         text="Si un compte existe avec cette adresse, un lien pour choisir un nouveau mot de passe "
                              "vient de partir. Il est valable 1 heure.")
    return _page("account_email_form.html", title="Mot de passe oublié", heading="Mot de passe oublié",
                 button="Recevoir un lien", action=url_for("account.forgot"))


@account_bp.route("/mot-de-passe/<token>", methods=["GET", "POST"], endpoint="reset")
def reset(token):
    rec, error = accounts.read_token("reset", token)
    if not rec:
        return _page("account_message.html", title="Lien invalide", heading="Lien invalide", text=error), 400
    if request.method == "POST":
        validate_csrf()
        password = request.form.get("password") or ""
        if password != (request.form.get("password2") or ""):
            flash("Les deux mots de passe ne sont pas identiques.", "warning")
        else:
            try:
                rec = accounts.set_password(rec["id"], password)
            except accounts.AccountError as exc:
                flash(str(exc), "warning")
            else:
                if rec.get("status") == "active":
                    accounts.login(rec)   # ce navigateur a prouvé l'accès à la boîte mail : il est reconnu
                    device_service.remove_all_but(rec["id"], session[accounts.SESSION_KEY]["d"])
                    flash("Nouveau mot de passe enregistré ✅ Les autres appareils sont déconnectés.", "success")
                    return redirect(url_for("account.page"))
                flash("Nouveau mot de passe enregistré.", "success")
                return redirect(url_for("account.login"))
    return _page("account_reset.html", title="Nouveau mot de passe", password_min=accounts.PASSWORD_MIN)


# ------------------------------------------------------------------ mon compte

def _account_page(rec: dict, new_key: str = ""):
    files = [m for m in load_db().values()
             if isinstance(m, dict) and m.get("account_id") == rec["id"]
             and (m.get("status") or "active").lower() in ("active", "pending")]
    return _page("account_page.html", title="Mon compte", rec=rec, file_count=len(files),
                 pending_count=sum(1 for m in files if (m.get("status") or "").lower() == "pending"),
                 limits=limits_table(), password_min=accounts.PASSWORD_MIN, new_key=new_key,
                 plan=plan_limits(rec), strikes_max=accounts.strikes_max(),
                 devices=sorted(device_service.devices(rec), key=lambda d: d.get("seen") or "", reverse=True),
                 this_device=device_service.current_device_id(rec))


@account_bp.route("/compte", methods=["GET"], endpoint="page")
def page():
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login", next="/compte"))
    return _account_page(rec)


def _check_enterprise_domain(email: str) -> None:
    """Mode entreprise : seules les adresses e-mail de l'entreprise peuvent créer un compte."""
    from flask import current_app
    if not current_app.config.get("ENTERPRISE_MODE"):
        return
    domains = {d.strip().lower().lstrip("@") for d in str(current_app.config.get("ENTERPRISE_EMAIL_DOMAINS") or "").split(",") if d.strip()}
    domain = email.rsplit("@", 1)[-1].lower() if "@" in email else ""
    if not domains or domain not in domains:
        raise accounts.AccountError("Inscription réservée aux adresses e-mail de l'entreprise.")


@account_bp.route("/compte/mes-donnees", methods=["POST"], endpoint="export_data")
def export_data():
    """« Télécharger mes données » : droit d'accès et portabilité (articles 15 et 20 du RGPD)."""
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login", next="/compte"))
    if not check_upload_rate(f"export:{rec['id']}", limit=10).allowed:
        flash("Vous avez déjà téléchargé vos données plusieurs fois : réessayez dans une heure.", "warning")
        return redirect(url_for("account.page") + "#mes-donnees")
    from datetime import date
    from pixshare.services.data_export_service import build_zip
    response = make_response(build_zip(accounts.get_account(rec["id"]) or rec))
    response.headers["Content-Type"] = "application/zip"
    response.headers["Content-Disposition"] = f'attachment; filename="mes-donnees-pixshare-{date.today().isoformat()}.zip"'
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Robots-Tag"] = "noindex"
    return response


@account_bp.route("/compte/appareils/retirer", methods=["POST"], endpoint="device_remove")
def device_remove():
    """Retire un appareil reconnu : il est déconnecté aussitôt et devra être vérifié par mail."""
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login"))
    if request.form.get("all_others") == "1":
        n = device_service.remove_all_but(rec["id"], device_service.current_device_id(rec))
        flash(f"{n} autre(s) appareil(s) déconnecté(s) ✅", "success")
    elif device_service.remove(rec["id"], request.form.get("device_id") or ""):
        flash("Appareil retiré et déconnecté ✅", "success")
    return redirect(url_for("account.page") + "#appareils")


@account_bp.route("/compte/profils", methods=["GET", "POST"], endpoint="upload_profiles")
def upload_profiles():
    """Profils d'envoi : réglages appliqués à chaque photo (taille, amélioration, filtre, informations,
    format, durée, vues)."""
    from pixshare.services import photo_filter_service as pfs
    from pixshare.services import upload_profile_service as ups
    from pixshare.services.settings_service import get_lifetime_choices

    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login", next="/compte/profils"))
    if request.method == "POST":
        validate_csrf()
        ok, message = ups.save(rec["id"], request.form)
        flash(message, "success" if ok else "danger")
        return redirect(url_for("account.upload_profiles"))
    items = ups.profiles(rec)
    editing = ups.get(rec, request.args.get("modifier") or "")
    blank = ups.clean({"name": ""}) if len(items) < ups.MAX_PROFILES else None
    if blank:
        blank["name"] = ""
    return render_template(
        "account_upload_profiles.html", items=[dict(p, summary=ups.summary(p)) for p in items],
        default=ups.default_id(rec), editing=editing, form=editing or blank, ups=ups,
        filters=pfs.FILTERS, lifetimes=get_lifetime_choices(), title="Profils d'envoi")


@account_bp.route("/compte/profils/<profile_id>/supprimer", methods=["POST"], endpoint="upload_profile_delete")
def upload_profile_delete(profile_id):
    from pixshare.services import upload_profile_service as ups
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login"))
    if ups.delete(rec["id"], profile_id):
        flash("Profil supprimé.", "success")
    return redirect(url_for("account.upload_profiles"))


@account_bp.route("/compte/profils/defaut", methods=["POST"], endpoint="upload_profile_default")
def upload_profile_default():
    from pixshare.services import upload_profile_service as ups
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login"))
    profile_id = (request.form.get("profile_id") or "").strip()
    if ups.set_default(rec["id"], profile_id):
        flash("Profil par défaut changé." if profile_id else "Plus de profil par défaut.", "success")
    return redirect(url_for("account.upload_profiles"))


@account_bp.route("/compte/extension/cle", methods=["POST"], endpoint="extension_key")
def extension_key():
    """Crée (ou remplace) la clé de l'extension et l'affiche une seule fois, sans passer par un cookie."""
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login"))
    key = accounts.create_extension_key(rec["id"])
    return _account_page(accounts.get_account(rec["id"]), new_key=key)


@account_bp.route("/compte/extension/supprimer", methods=["POST"], endpoint="extension_revoke")
def extension_revoke():
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login"))
    accounts.revoke_extension_key(rec["id"])
    flash("Clé de l'extension supprimée : l'extension ne peut plus rien envoyer.", "success")
    return redirect(url_for("account.page") + "#extension")


@account_bp.route("/compte/mot-de-passe", methods=["POST"], endpoint="change_password")
def change_password():
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login"))
    if not accounts.authenticate(rec["email"], request.form.get("current_password") or ""):
        flash("Mot de passe actuel incorrect.", "danger")
    elif (request.form.get("password") or "") != (request.form.get("password2") or ""):
        flash("Les deux nouveaux mots de passe ne sont pas identiques.", "warning")
    else:
        try:
            rec = accounts.set_password(rec["id"], request.form.get("password") or "")
        except accounts.AccountError as exc:
            flash(str(exc), "warning")
        else:
            here = device_service.current_device_id(rec)
            accounts.login(rec, here)
            device_service.remove_all_but(rec["id"], session[accounts.SESSION_KEY]["d"])
            flash("Mot de passe changé ✅ Les autres appareils sont déconnectés et devront être vérifiés.", "success")
    return redirect(url_for("account.page"))


@account_bp.route("/compte/supprimer", methods=["POST"], endpoint="delete")
def delete():
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        return redirect(url_for("account.login"))
    if request.form.get("confirm") != "1" or not accounts.authenticate(rec["email"], request.form.get("password") or ""):
        flash("Cochez la case et indiquez votre mot de passe pour supprimer le compte.", "danger")
        return redirect(url_for("account.page"))
    from pixshare.services.legal_log_service import COMPTE_SUPPRESSION, record as legal_record
    legal_record(COMPTE_SUPPRESSION, rec["id"], author=rec.get("email", ""))
    removed = accounts.delete_account(rec["id"])
    flash(f"Compte supprimé, avec ses {removed} photo(s) et vidéo(s). Votre adresse e-mail a été effacée.", "success")
    return redirect(url_for("public.index"))


# ------------------------------------------------------------------ fichiers du membre

@account_bp.route("/mes-images/<file_id>/apercu", endpoint="owner_preview")
def owner_preview(file_id):
    """Aperçu d'une image pour celui qui l'a envoyée (même en attente de modération), sur tous ses appareils."""
    meta = load_db().get(file_id)
    if not isinstance(meta, dict) or (meta.get("status") or "active").lower() not in ("active", "pending"):
        abort(404)
    if not (is_owner(meta) or is_admin()):
        abort(404)
    folder = current_app.config["UPLOAD_FOLDER"]
    name = os.path.basename(str(meta.get("server_name") or ""))
    if os.path.isfile(medium_path(file_id)):
        name = os.path.basename(medium_path(file_id))
    if not name or not os.path.isfile(os.path.join(folder, name)):
        abort(404)
    response = make_response(send_from_directory(folder, name, as_attachment=False))
    response.headers["Cache-Control"] = "private, max-age=300"
    response.headers["X-Robots-Tag"] = "noindex, noimageindex"
    return response


@account_bp.route("/remplacer/<file_id>", methods=["POST"], endpoint="replace")
def replace(file_id):
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        flash("Remplacer une image en gardant son lien est réservé aux comptes.", "warning")
        return redirect(url_for("account.login"))
    back = redirect(url_for("public.index") + f"#file-{file_id}")
    meta = load_db().get(file_id)
    if not isinstance(meta, dict) or meta.get("account_id") != rec["id"]:
        abort(404)
    restoring = (meta.get("status") or "").lower() == "deleted"
    if restoring:
        from pixshare.services.file_service import can_replace_removed
        if not can_replace_removed(meta, rec["id"]):
            abort(404)
    elif (meta.get("status") or "active").lower() not in ("active", "pending"):
        abort(404)
    if _blocked():
        abort(403)
    if not upload_service_enabled():
        flash("Le service d'envoi est suspendu pour le moment.", "warning")
        return back
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Choisissez la nouvelle photo.", "warning")
        return back
    safe_name = secure_filename(f.filename)
    if not safe_name or not allowed_file(safe_name, member=True, pdf=pdf_allowed()):
        flash("Ce format n'est pas accepté : seulement des photos, des vidéos, des sons et des PDF.", "danger")
        return back
    ip = get_client_ip()
    rate = check_upload_rate(f"acct:{rec['id']}", exempt=is_admin(), limit=get_uploads_per_hour(rec))
    if not rate.allowed:
        flash(limit_message(rate, member=True), "warning")
        return back
    if not has_room_for(request.content_length):
        flash("Le stockage est plein pour le moment. Réessayez un peu plus tard.", "warning")
        return back
    max_bytes = get_max_upload_size_bytes()
    if (request.content_length or 0) > max_bytes:
        flash(f"Trop volumineux. Taille maximale : {get_max_upload_size_mb()} Mo.", "danger")
        return back
    try:
        replace_file(file_id, f, f.filename, ip, max_bytes)
    except FileTooLargeError:
        flash(f"Trop volumineux. Taille maximale : {get_max_upload_size_mb()} Mo.", "danger")
        return back
    except BannedImageError:
        flash("Cette image a déjà été refusée par la modération : elle ne peut pas être publiée.", "danger")
        return back
    except FileContentError as exc:
        flash(str(exc) or CONTENT_ERROR_MESSAGE, "danger")
        return back
    except FileNotFoundError:
        abort(404)
    if requires_image_moderation(safe_name):
        flash("Image remplacée ✅ Le lien reste le même. Elle redevient visible après la vérification automatique "
              "(les anciennes copies en cache peuvent mettre quelques minutes à disparaître).", "success")
    else:
        flash("Photo remplacée ✅ Le lien reste le même.", "success")
    return back


@account_bp.route("/filtre/<file_id>", methods=["POST"], endpoint="photo_filter")
def photo_filter(file_id):
    """Change le filtre d'une image déjà envoyée (même lien). Réservé au compte qui l'a envoyée."""
    validate_csrf()
    rec = accounts.current_account()
    if not rec:
        flash("Changer le filtre d'une image est réservé aux comptes.", "warning")
        return redirect(url_for("account.login"))
    back = redirect(url_for("public.index") + f"#file-{file_id}")
    meta = load_db().get(file_id)
    if not isinstance(meta, dict) or meta.get("account_id") != rec["id"]:
        abort(404)
    if _blocked():
        abort(403)
    if not upload_service_enabled():
        flash("Le service d'envoi est suspendu pour le moment.", "warning")
        return back
    rate = check_upload_rate(f"acct:{rec['id']}", exempt=is_admin(), limit=get_uploads_per_hour(rec))
    if not rate.allowed:
        flash(limit_message(rate, member=True), "warning")
        return back
    try:
        size = os.path.getsize(os.path.join(current_app.config["UPLOAD_FOLDER"],
                                            os.path.basename(str(meta.get("server_name") or ""))))
    except OSError:
        size = 0
    if not has_room_for(size * 2):
        flash("Le stockage est plein pour le moment. Réessayez un peu plus tard.", "warning")
        return back
    from pixshare.services import photo_filter_service as pfs
    name = (request.form.get("photo_filter") or "").strip().lower()
    strength = pfs.parse_strength(request.form.get("filter_strength"))
    try:
        set_photo_filter(file_id, rec["id"], name, strength, get_client_ip(), get_max_upload_size_bytes())
    except FilterError as exc:
        flash(str(exc), "warning")
        return back
    except FileTooLargeError:
        flash(f"Trop volumineux. Taille maximale : {get_max_upload_size_mb()} Mo.", "danger")
        return back
    except BannedImageError:
        flash("Cette image a déjà été refusée par la modération : elle ne peut pas être publiée.", "danger")
        return back
    except FileContentError as exc:
        flash(str(exc) or CONTENT_ERROR_MESSAGE, "danger")
        return back
    except FileNotFoundError:
        abort(404)
    if name:
        flash("Filtre appliqué ✅ Le lien reste le même. L'image redevient visible après la vérification "
              "automatique (les anciennes copies en cache peuvent mettre quelques minutes à disparaître).", "success")
    else:
        flash("Photo d'origine remise ✅ Le lien reste le même. L'image redevient visible après la vérification "
              "automatique.", "success")
    return back


# ------------------------------------------------------------------ mode Document (membres)

def _doc_image():
    """Image envoyée par l'aperçu (déjà réduite par le navigateur) ; None si absente ou illisible."""
    from PIL import Image, ImageOps
    f = request.files.get("image")
    if not f:
        return None
    data = f.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        return None
    try:
        img = Image.open(io.BytesIO(data))
        img = ImageOps.exif_transpose(img) or img
        img.thumbnail((1600, 1600))
        return img.convert("RGB")
    except Exception:
        return None


def _doc_guard():
    validate_csrf()
    rec = accounts.current_account()
    from pixshare.services import guest_pass_service as guest_pass
    if not rec and not is_admin():
        # Sans compte : la numérisation est une option avancée. Son aperçu est permis si ces options
        # sont proposées (seul l'envoi compte comme une utilisation), avec une limite plus basse.
        if not guest_pass.offered():
            abort(403)
        from pixshare.services.request_service import get_client_ip
        if not check_upload_rate(f"docscan:ip:{get_client_ip() or 'inconnue'}", limit=40).allowed:
            abort(429)
        return
    key = f"docscan:{rec['id'] if rec else 'admin'}"
    if not check_upload_rate(key, exempt=is_admin(), limit=120).allowed:
        abort(429)


@account_bp.route("/outils/document/coins", methods=["POST"], endpoint="document_corners")
def document_corners():
    """Trouve les 4 coins de la feuille sur la photo (aperçu du formulaire d'envoi)."""
    _doc_guard()
    from pixshare.services import photo_filter_service as pfs
    img = _doc_image()
    if img is None:
        return {"error": "Photo illisible."}, 400
    corners, found = pfs.detect_corners(img)
    # Rendu conseillé : « scan » pour une feuille claire, « telle » pour une page colorée ou foncée.
    return {"corners": corners, "found": found, "mode": pfs.suggest_mode(img, corners) if found else "scan"}


@account_bp.route("/outils/document/apercu", methods=["POST"], endpoint="document_preview")
def document_preview():
    """Aperçu de la page redressée (petite image JPEG, rien n'est gardé)."""
    _doc_guard()
    from pixshare.services import photo_filter_service as pfs
    img = _doc_image()
    corners = pfs.parse_corners(request.form.get("corners"))
    if img is None or corners is None:
        return {"error": "Coins ou photo invalides."}, 400
    page = pfs.straighten(img, corners, (request.form.get("mode") or "scan").lower(), max_side=1000)
    buf = io.BytesIO()
    page.save(buf, "JPEG", quality=85)
    response = make_response(buf.getvalue())
    response.headers.update({"Content-Type": "image/jpeg", "Cache-Control": "no-store", "X-Robots-Tag": "noindex"})
    return response
