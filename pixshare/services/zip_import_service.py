"""Envoi d'un .zip de photos (comptes et admin seulement).

Le .zip lui-même n'est jamais gardé ni partagé : chaque photo trouvée dedans est sortie une par une et
envoyée comme une photo normale (vérification du contenu, filtre de modération, limites d'envoi).
Tout le reste est ignoré : dossiers, fichiers cachés (__MACOSX, .DS_Store…), autres formats,
zip dans le zip, fichiers protégés par un mot de passe ou abîmés.

Protections :
- le .zip ne dépasse pas la taille maximale d'un envoi du compte ;
- chaque photo non plus ;
- 50 photos au plus par envoi (tous les .zip de l'envoi ensemble) ;
- le total décompressé est plafonné, et chaque photo est lue avec une limite d'octets : la taille
  annoncée dans le .zip n'est jamais crue sur parole (protection contre les « bombes zip »).
"""
from __future__ import annotations

import mimetypes
import os
import tempfile
import zipfile
import zlib

from werkzeug.datastructures import FileStorage

from .file_service import IMAGE_EXTENSIONS

ZIP_EXTENSION = ".zip"
MAX_PHOTOS = 50
TOTAL_FACTOR = 2            # total décompressé : au plus 2 fois la taille maximale d'un envoi
CHUNK = 1024 * 1024
MEMORY_PER_PHOTO = 2 * 1024 * 1024   # au-delà, la photo sortie du .zip attend sur le disque, pas en mémoire

ZIP_FOR_MEMBERS = ("Les fichiers .zip de photos sont réservés aux comptes gratuits : "
                   "créez-en un en une minute pour les envoyer.")


def is_zip_filename(filename) -> bool:
    return bool(filename) and os.path.splitext(str(filename).lower())[1] == ZIP_EXTENSION


def _stream_size(stream) -> int:
    try:
        here = stream.tell()
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(here)
        return size
    except (AttributeError, OSError, ValueError):
        return -1


def _junk(path: str, base: str) -> bool:
    """Fichiers que les ordinateurs ajoutent tout seuls : on les ignore sans en parler."""
    low = path.lower()
    return base.startswith(".") or low.startswith("__macosx/") or "/__macosx/" in low or base.lower() == "thumbs.db"


def _copy_capped(src, dst, limit: int) -> int:
    """Copie au plus ``limit`` octets ; renvoie -1 si le fichier en contient plus."""
    copied = 0
    while True:
        chunk = src.read(CHUNK)
        if not chunk:
            return copied
        copied += len(chunk)
        if copied > limit:
            return -1
        dst.write(chunk)


def expand(upload, max_bytes: int, budget: int = MAX_PHOTOS) -> dict:
    """Sort les photos d'un .zip envoyé. Renvoie un dict :
    photos (FileStorage prêtes à envoyer), error (le .zip entier est refusé), ignored (autres fichiers),
    too_big (photos trop lourdes), too_many (plus de ``budget`` photos : les suivantes ne sont pas prises)."""
    result = {"name": upload.filename or "archive.zip", "photos": [], "error": "", "ignored": 0,
              "too_big": 0, "too_many": False}
    stream = upload.stream
    size = _stream_size(stream)
    if size > max_bytes:
        result["error"] = f"trop volumineux (maximum {max_bytes // (1024 * 1024)} Mo pour un .zip)"
        return result
    try:
        stream.seek(0)
        archive = zipfile.ZipFile(stream)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError, EOFError):
        result["error"] = "ce n'est pas un vrai fichier .zip"
        return result

    total_cap = max_bytes * TOTAL_FACTOR
    total = 0
    photos = result["photos"]
    with archive:
        for info in archive.infolist():
            path = info.filename.replace("\\", "/")
            base = path.rsplit("/", 1)[-1].strip()
            if info.is_dir() or not base or _junk(path, base):
                continue
            ext = os.path.splitext(base.lower())[1]
            if ext not in IMAGE_EXTENSIONS or info.flag_bits & 0x1:   # autre format, ou protégé par mot de passe
                result["ignored"] += 1
                continue
            if len(photos) >= budget:
                result["too_many"] = True
                break
            limit = min(max_bytes, total_cap - total)
            if info.file_size > limit:
                result["too_big"] += 1
                continue
            tmp = tempfile.SpooledTemporaryFile(max_size=MEMORY_PER_PHOTO)
            try:
                with archive.open(info) as src:
                    copied = _copy_capped(src, tmp, limit)
            except (zipfile.BadZipFile, zlib.error, OSError, EOFError, RuntimeError, NotImplementedError):
                tmp.close()
                result["ignored"] += 1
                continue
            if copied < 0:          # taille annoncée fausse : plus gros que prévu
                tmp.close()
                result["too_big"] += 1
                continue
            if copied == 0:
                tmp.close()
                result["ignored"] += 1
                continue
            total += copied
            tmp.seek(0)
            content_type = mimetypes.guess_type(base)[0] or "application/octet-stream"
            photos.append(FileStorage(stream=tmp, filename=base, content_type=content_type))
    return result


def expand_all(files, max_bytes: int) -> tuple[list, list[str], int]:
    """Remplace chaque .zip de l'envoi par les photos qu'il contient (les autres fichiers restent tels quels).
    Renvoie (fichiers, messages pour la personne, nombre de photos sorties des .zip)."""
    out, notes, from_zip = [], [], 0
    for upload in files:
        if not is_zip_filename(upload.filename):
            out.append(upload)
            continue
        res = expand(upload, max_bytes, budget=MAX_PHOTOS - from_zip)
        if res["error"]:
            notes.append(f"« {res['name']} » : {res['error']}")
            continue
        found = len(res["photos"])
        from_zip += found
        out.extend(res["photos"])
        if found:
            notes.append(f"« {res['name']} » : {found} photo{'s' if found > 1 else ''} trouvée{'s' if found > 1 else ''}, "
                         f"chacune vérifiée comme un envoi normal")
        else:
            notes.append(f"« {res['name']} » : aucune photo trouvée dedans")
        if res["ignored"]:
            n = res["ignored"]
            notes.append(f"« {res['name']} » : {n} fichier{'s' if n > 1 else ''} ignoré{'s' if n > 1 else ''} "
                         f"(seules les photos sont gardées)")
        if res["too_big"]:
            n = res["too_big"]
            notes.append(f"« {res['name']} » : {n} photo{'s' if n > 1 else ''} trop lourde{'s' if n > 1 else ''}, "
                         f"non prise{'s' if n > 1 else ''} (maximum {max_bytes // (1024 * 1024)} Mo)")
        if res["too_many"]:
            notes.append(f"{MAX_PHOTOS} photos au plus par .zip : les suivantes n'ont pas été prises")
    return out, notes, from_zip


def close_all(files) -> None:
    """Libère les fichiers temporaires des photos sorties des .zip (après l'envoi)."""
    for upload in files:
        try:
            upload.stream.close()
        except Exception:
            pass
