"""Questions fréquentes. Les chiffres viennent des réglages : la page reste juste quand l'admin les change."""
from __future__ import annotations


def faq() -> list[dict]:
    from pixshare.services.settings_service import get_support_url, limits_table

    lim = limits_table()
    guest, member = lim["guest"], lim["member"]
    albums = lim.get("albums")
    sections = [
        ("Envoyer une photo", [
            ("Faut-il créer un compte pour envoyer une image ?",
             f"Non. Vous pouvez envoyer une photo ou une vidéo sans inscription, gardée jusqu'à {guest['life']}, "
             f"{guest['mb']} Mo au maximum. Un compte gratuit permet d'aller plus loin."
             + (f" Sans compte, les options avancées (mot de passe, limite de vues, filtres, scanner de documents, "
                f"sons, jusqu'à {lim['guest_pass_mb']} Mo et {lim['guest_pass_life']}) sont aussi possibles "
                f"{lim['guest_pass']} fois par heure : un compteur affiche ce qu'il vous reste."
                if lim.get("guest_pass") else ""), []),
            ("Quels formats sont acceptés ?",
             "Les images JPG, PNG, GIF, WebP, HEIC (photos d'iPhone), TIFF et BMP, et les vidéos MP4, WebM, MOV et AVI. "
             "Avec un compte gratuit, aussi les sons MP3, M4A, AAC, OGG, Opus, WAV et FLAC, à écouter directement "
             "depuis le lien. Seulement des sons dont vous avez les droits : pas de musique copiée. "
             "Les comptes peuvent aussi envoyer des documents PDF (50 pages au plus) : la page de partage montre "
             "la 1re page, avec les boutons Ouvrir et Télécharger. Chaque page est vérifiée par le filtre comme une "
             "photo ; un PDF qui contient un script, une pièce jointe cachée ou une action automatique est refusé, "
             "et le nom de l'auteur enregistré dans le PDF est retiré.", []),
            ("Puis-je envoyer un .zip de photos ?",
             f"Oui, avec un compte gratuit : choisissez le .zip comme une photo ({member['mb']} Mo au plus). "
             "PixShare en sort les photos une par une (50 au plus) et chacune est vérifiée et comptée comme un envoi "
             "normal, avec son propre lien. Tout le reste est ignoré : autres fichiers, dossiers, zip dans le zip, "
             "fichiers protégés par un mot de passe. Le .zip lui-même n'est jamais gardé ni partagé.", []),
            ("Quelle est la taille maximale d'une photo ou d'une vidéo ?",
             f"{guest['mb']} Mo sans compte, et {member['mb']} Mo avec un compte gratuit.", []),
            ("Combien de temps ma photo reste-t-elle en ligne ?",
             f"Le temps que vous choisissez au moment de l'envoi : jusqu'à {guest['life']} sans compte, "
             f"et jusqu'à {member['life']} avec un compte gratuit. Ensuite, elle est supprimée automatiquement. "
             "Si une image doit d'abord être vérifiée, le compte à rebours ne commence qu'après la vérification. "
             "Un fichier que personne ne regarde pendant 30 jours est supprimé plus tôt ; avec un compte, "
             "vous êtes prévenu par mail 5 jours avant, et il suffit de l'ouvrir pour le garder.", []),
            ("Comment envoyer une capture d'écran ?",
             "Sur Windows : appuyez sur Win + Maj + S, tracez le rectangle à capturer, puis faites Ctrl + V sur PixShare. "
             "Sur Mac : Cmd + Ctrl + Maj + 4, tracez le rectangle, puis Cmd + V. "
             "Si le collage ne fait rien, enregistrez la capture dans un fichier, puis glissez-la n'importe où sur la page "
             "ou choisissez-la avec « Choisir des photos ». Une fois l'image prête, appuyez sur Entrée pour l'envoyer ; "
             "vous pouvez la recadrer avant. Sur téléphone, faites la capture avec les touches de l'appareil, "
             "puis choisissez-la dans la galerie.", []),
            ("Mes photos perdent-elles en qualité ?",
             "Non : vos images ne sont pas recompressées. Seules les informations cachées (position GPS, modèle "
             "d'appareil, date) sont retirées pour protéger votre vie privée. Vous pouvez aussi redimensionner "
             "une image avant l'envoi, si vous le souhaitez.", []),
            ("Qu'est-ce qu'un profil d'envoi ?",
             "Avec un compte, dans « Mon compte » → « Profils d'envoi », vous préparez des réglages appliqués à "
             "chaque photo envoyée : taille maximale, amélioration, filtre, format (JPEG ou WebP) et qualité, durée "
             "de conservation, nombre de vues, et les informations de la photo : tout retirer (par défaut), garder "
             "tout sauf la position GPS, ou tout garder. Jusqu'à 5 profils, dont un par défaut, à choisir au moment "
             "d'envoyer. Les vidéos, les sons et les PDF ne sont pas modifiés.", []),
        ]),
        ("Partager", [
            ("Comment partager mon image ?",
             "Après l'envoi, PixShare vous donne un lien à copier, ainsi que des codes prêts à coller pour les "
             "forums, les sites, Discord ou Markdown. Vous les retrouvez à tout moment dans « Mes envois », "
             "sur la page d'accueil.", []),
            ("Puis-je protéger mon image par un mot de passe ?",
             "Oui, avec un compte gratuit. Vous pouvez aussi faire supprimer l'image automatiquement après un "
             "nombre de vues choisi.", []),
            ("Pourquoi voit-on « Image indisponible » à la place de ma photo ?",
             "Cette vignette s'affiche quand l'adresse d'une image ne fonctionne plus : la photo a expiré ou a été "
             "supprimée, elle a été refusée par la vérification, ou elle est protégée par un mot de passe ou une limite "
             "de vues. Si vous pensez à une erreur, écrivez-nous avec le lien de l'image.",
             [("Formulaire de contact", "public.contact")]),
            ("Comment supprimer ma photo avant la fin ?",
             "Dans « Mes envois », sur la page d'accueil, depuis le navigateur qui a servi à l'envoyer. "
             "Avec un compte, vous pouvez le faire depuis n'importe lequel de vos appareils.", []),
            ("Puis-je remplacer une image sans changer le lien ?",
             "Oui, avec un compte gratuit : la nouvelle image prend la place de l'ancienne, et le lien déjà "
             "partagé continue de fonctionner. Pour seulement changer le filtre (noir et blanc, dramatique…), "
             "voir la question sur les filtres plus bas.", []),
        ]),
        ("Compte gratuit", [
            ("Qu'apporte un compte gratuit ?",
             f"Des photos et vidéos gardées jusqu'à {member['life']} et jusqu'à {member['mb']} Mo, vos images sur tous vos "
             "appareils, le mot de passe et la limite de vues, l'amélioration des photos, les filtres et le scanner de documents, le remplacement sans "
             "changer le lien, l'extension pour navigateur"
             + (", et les albums souvenirs à partager par QR code." if albums else "."),
             [("Créer un compte", "account.signup")]),
            ("Comment transformer la photo d'une feuille en document lisible ?",
             ("Avec un compte gratuit (ou avec une utilisation des options avancées sans compte), choisissez"
              if lim.get("guest_pass") else "Avec un compte gratuit, choisissez")
             + " le filtre « 📄 Document » avant l'envoi : PixShare trouve les bords "
             "de la page (vous pouvez déplacer les coins du doigt), la redresse, blanchit le fond et noircit le texte. "
             "La page de partage propose ensuite le document en PDF au format A4. Le texte reste une image : "
             "il ne peut pas encore être copié.", [("Créer un compte", "account.signup")]),
            ("Quels filtres photo sont disponibles ?",
             "Avec un compte gratuit, ou sans compte avec une utilisation des options avancées : noir et blanc, dramatique, rétro, vintage, intense, chaud, froid et doux, "
             "avec une intensité réglable. L'aperçu montre exactement le résultat avant l'envoi.", []),
            ("Puis-je changer le filtre d'une photo déjà envoyée ?",
             "Oui, avec un compte gratuit : dans « Mes envois », ouvrez « 🎨 Changer le filtre » sous la photo, choisissez "
             "le filtre et l'intensité, puis « Appliquer ». Le lien, la durée restante et les vues ne changent pas. "
             "« Normal (photo d'origine) » remet la photo d'avant. Pour cela, PixShare garde la photo d'origine à part, "
             "sans jamais la rendre publique, tant qu'un filtre est appliqué ; elle est effacée avec l'image. "
             "La photo filtrée est vérifiée à nouveau : elle peut rester indisponible quelques instants avant de redevenir visible.", []),
            ("Comment supprimer mon compte ?",
             "Dans « Mon compte », en bas de la page : « Supprimer mon compte ». Toutes vos photos, vos vidéos et vos albums "
             "sont alors supprimés, définitivement.", []),
            ("Mon compte peut-il être fermé si je ne l'utilise pas ?",
             "Oui, au bout de 6 mois sans aucune connexion, aucune visite du site avec votre compte connecté et aucun envoi. "
             "Vous êtes prévenu par mail un mois avant, puis chaque semaine : il suffit de vous connecter pour garder "
             "votre compte. Sinon, il est fermé avec ses photos, ses vidéos et ses albums.", []),
        ]),
    ]
    if albums:
        sections.append(("Albums souvenirs", [
            ("Comment créer un album pour un mariage ou une fête ?",
             "Avec un compte gratuit, ouvrez « Mes albums », donnez un nom à l'album et choisissez le style de "
             "votre événement. Partagez ensuite le QR code : vos invités voient les photos et ajoutent les leurs, "
             "sans application ni inscription.",
             [("Découvrir les albums souvenirs", "public.albums_info")]),
        ]))
    sections.append(("Confidentialité et sécurité", [
        ("Qui peut voir mes images ?",
         "Uniquement les personnes à qui vous donnez le lien. Vos images ne sont listées nulle part sur le site.", []),
        ("Mes images apparaissent-elles sur Google ?",
         "Non. Vos photos, vos vidéos et vos albums n'apparaissent pas dans les résultats de Google : le site "
         "demande aux moteurs de recherche de ne pas les référencer. Seules les personnes qui ont le lien peuvent "
         "les voir.", []),
        ("Pourquoi mon image a-t-elle été refusée ou supprimée ?",
         "Les images sont vérifiées automatiquement : la nudité, la pornographie et les contenus illégaux sont "
         "interdits par les conditions d'utilisation. Une image douteuse peut être mise de côté pour vérification, "
         "ou supprimée. Dans ce cas, un message vous indique laquelle et pourquoi, et elle reste indiquée "
         "7 jours dans « Mes envois ». Avec un compte, ce message vous suit sur tous vos appareils, et vous "
         "pouvez remplacer l'image par une autre en gardant le même lien. Une image déjà interdite (même "
         "renommée ou redimensionnée) ne peut pas être republiée. Si vous pensez à une erreur, demandez un réexamen par "
         "une personne depuis le formulaire de contact, en choisissant « Contester une décision de modération ».",
         [("Contester une décision (formulaire de contact)", "public.contact"),
          ("Lire les conditions d'utilisation", "public.cgu")]),
        ("Comment signaler un contenu ?",
         "Avec le bouton « Signaler » sous chaque image, ou par le formulaire de contact. Les signalements sont "
         "vérifiés, et une image signalée peut être masquée en attendant la vérification.", [("Formulaire de contact", "public.contact")]),
        ("Peut-on installer PixShare sur son téléphone ?",
         "Oui. Sur Android, dans Chrome ou Samsung Internet, ouvrez le menu du navigateur puis « Installer l'application » "
         "(ou « Ajouter à l'écran d'accueil »). PixShare apparaît alors dans le menu « Partager » de votre galerie : "
         "choisissez une photo, « Partager », puis PixShare, et elle arrive directement dans le formulaire d'envoi. "
         "Sur iPhone, « Ajouter à l'écran d'accueil » fonctionne aussi, mais Safari ne permet pas encore le partage "
         "depuis la galerie. Sur ordinateur, vous pouvez aussi coller une capture d'écran avec Ctrl+V, ou envoyer "
         "jusqu'à 10 photos d'un coup.", []),
        ("Pourquoi me demande-t-on un code par mail à la connexion ?",
         "Pour protéger votre compte et vos albums : sur un appareil ou un navigateur que le site ne connaît pas encore, "
         "le bon mot de passe ne suffit pas, il faut aussi le code à 6 chiffres reçu par mail. Ensuite, cet appareil est "
         "reconnu et le code n'est plus demandé. Vous pouvez voir et retirer vos appareils dans « Mon compte ». "
         "Si vous recevez un code sans l'avoir demandé, quelqu'un connaît votre mot de passe : utilisez le bouton "
         "« Ce n'était pas moi » du mail.", []),
        ("Le site utilise-t-il des cookies de pistage ?",
         "Non. PixShare n'utilise que des cookies techniques, nécessaires au fonctionnement du site (sécurité, "
         "connexion, historique de vos envois, et, pour une photo à vues limitées, le comptage des vues), sans publicité ni mesure d'audience.",
         [("Mentions légales", "public.mentions_legales")]),
        ("Le service est-il payant ?",
         "Non, PixShare est gratuit et sans publicité."
         + (" Si vous souhaitez soutenir le site, vous pouvez faire un don." if get_support_url() else ""),
         [("☕ Soutenir PixShare", get_support_url())] if get_support_url() else []),
    ]))
    # Ancres fixes pour les questions vers lesquelles le site renvoie (ex. « Pourquoi ? » sous une image retirée).
    anchors = {"Pourquoi mon image a-t-elle été refusée ou supprimée ?": "image-retiree"}
    return [{"title": title, "items": [{"q": q, "a": a, "links": links, "id": anchors.get(q, "")} for q, a, links in items]}
            for title, items in sections]
