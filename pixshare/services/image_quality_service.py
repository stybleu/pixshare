from __future__ import annotations

import io

from PIL import Image, ImageEnhance, ImageFilter, ImageOps

# Protection contre les images gigantesques / decompression bombs
Image.MAX_IMAGE_PIXELS = 60_000_000

# Support HEIC / HEIF via pillow-heif
try:
    import pillow_heif
    pillow_heif.register_heif_opener()
    HEIF_AVAILABLE = True
except Exception:
    HEIF_AVAILABLE = False


SUPPORTED_ENHANCE_EXTENSIONS = {
    ".jpg", ".jpeg",
    ".png",
    ".webp",
    ".tif", ".tiff",
    ".avif",
    ".heic", ".heif",
}

# Curseur du formulaire : 0 = rien, 10 = léger, 20 = moyen, 30 = fort.
MIN_STRENGTH = 0
MAX_STRENGTH = 30
DEFAULT_STRENGTH = 10


def can_enhance_extension(ext: str) -> bool:
    ext = (ext or "").lower()

    if ext in {".heic", ".heif"} and not HEIF_AVAILABLE:
        return False

    return ext in SUPPORTED_ENHANCE_EXTENSIONS


def get_output_extension(ext: str) -> str:
    """
    Retourne l'extension finale après amélioration.
    HEIC / HEIF sont convertis en JPG pour compatibilité navigateur.
    """
    ext = (ext or "").lower()

    if ext in {".heic", ".heif"}:
        return ".jpg"

    return ext


def parse_strength(value, default: int = DEFAULT_STRENGTH) -> int:
    """Valeur du curseur, ramenée entre 0 et 30 (valeur absurde -> défaut)."""
    try:
        strength = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default
    return max(MIN_STRENGTH, min(MAX_STRENGTH, strength))


def _auto_levels(rgb: Image.Image) -> Image.Image:
    """Étire la luminosité (noirs plus noirs, blancs plus blancs) sans changer les teintes."""
    try:
        return ImageOps.autocontrast(rgb, cutoff=(0.5, 0.5), preserve_tone=True)
    except TypeError:  # vieux Pillow sans preserve_tone
        return ImageOps.autocontrast(rgb, cutoff=0.5)


def _enhance_rgb(rgb: Image.Image, strength: int) -> Image.Image:
    t = strength / MAX_STRENGTH  # 0 -> 1

    # 1) Niveaux automatiques, dosés par le curseur.
    leveled = _auto_levels(rgb)
    rgb = Image.blend(rgb, leveled, 0.7 * t)

    # 2) Couleurs un peu plus vives (jusqu'à +15 %).
    rgb = ImageEnhance.Color(rgb).enhance(1.0 + 0.15 * t)

    # 3) Netteté « masque flou » : rayon adapté à la taille de la photo,
    #    seuil pour ne pas renforcer le grain des zones unies.
    radius = max(0.8, min(rgb.size) / 1200.0)
    percent = int(30 + 120 * t)
    rgb = rgb.filter(ImageFilter.UnsharpMask(radius=radius, percent=percent, threshold=3))
    return rgb


def enhance_image_bytes(file_bytes: bytes, ext: str, strength: int = DEFAULT_STRENGTH) -> bytes:
    """
    Améliore légèrement une photo. En cas de doute (format illisible, image
    animée, force 0...), renvoie l'objet d'origine tel quel.
    """
    strength = parse_strength(strength)
    if strength <= 0:
        return file_bytes
    return transform_image_bytes(file_bytes, ext, lambda rgb: _enhance_rgb(rgb, strength))


def crop_box_pixels(crop, width: int, height: int):
    """(x, y, l, h) en proportions → boîte en pixels pour Pillow (au moins 1 px, dans l'image)."""
    x, y, w, h = crop
    left = max(0, min(width - 1, int(round(x * width))))
    top = max(0, min(height - 1, int(round(y * height))))
    right = max(left + 1, min(width, int(round((x + w) * width))))
    bottom = max(top + 1, min(height, int(round((y + h) * height))))
    return left, top, right, bottom


OUTPUT_FORMATS = {"jpeg": ".jpg", "webp": ".webp"}   # conversion choisie dans un profil d'envoi


def output_extension(ext: str, out_format: str = "") -> str:
    """Extension finale : celle du format choisi (JPEG, WebP), sinon celle d'après amélioration."""
    return OUTPUT_FORMATS.get(out_format or "") or get_output_extension(ext)


def transform_image_bytes(file_bytes: bytes, ext: str, transform=None, crop=None, max_side: int = 0,
                          out_format: str = "", quality: int | None = None, metadata: str = "retirer",
                          force: bool = False) -> bytes:
    """Ouvre la photo (remise dans le bon sens), applique ``transform(rgb) -> rgb`` et la réenregistre
    dans le même format. Image animée, illisible ou format non géré : renvoie l'original tel quel.
    Si la transformation change la taille (document redressé), la transparence est abandonnée.

    Profils d'envoi : ``max_side`` réduit la photo (côté le plus long), ``out_format`` la convertit en JPEG
    ou WebP avec la ``quality`` choisie, ``metadata`` garde ses informations (« garder ») ou toutes sauf
    la position (« sans_gps »). Si rien ne change, l'original est renvoyé tel quel (pas de recompression)."""
    ext = (ext or "").lower()
    if not can_enhance_extension(ext):
        return file_bytes
    target = OUTPUT_FORMATS.get(out_format or "")

    try:
        with Image.open(io.BytesIO(file_bytes)) as src:
            if getattr(src, "is_animated", False) and getattr(src, "n_frames", 1) > 1:
                return file_bytes  # on ne casse pas les animations

            icc = src.info.get("icc_profile")
            xmp = src.info.get("xmp") if metadata == "garder" else None
            # Remet la photo dans le bon sens (téléphones) avant de la réenregistrer.
            img = ImageOps.exif_transpose(src)
            if img is None:
                img = src.copy()
            exif_bytes = None
            if metadata in ("garder", "sans_gps"):
                try:
                    exif = img.getexif()          # (orientation déjà appliquée : retirée de l'EXIF)
                    if metadata == "sans_gps" and 0x8825 in exif:
                        del exif[0x8825]
                    exif_bytes = exif.tobytes() if len(exif) else None
                except Exception:
                    exif_bytes = None
            if crop:
                # Recadrage choisi au doigt : fait ici, sur la photo d'origine (qualité et transparence gardées).
                img = img.crop(crop_box_pixels(crop, img.width, img.height))
            resized = False
            if max_side and max(img.size) > int(max_side):
                img = img.copy()
                img.thumbnail((int(max_side), int(max_side)), Image.LANCZOS)
                resized = True
            same_format = not target or target == get_output_extension(ext) or (
                target == ".jpg" and ext in {".jpg", ".jpeg"})
            if transform is None and not crop and not resized and same_format and not force:
                return file_bytes             # rien à changer : pas de recompression

            has_alpha = img.mode in ("RGBA", "LA", "PA") or (
                img.mode == "P" and "transparency" in img.info
            )
            if has_alpha:
                img = img.convert("RGBA")
                alpha = img.getchannel("A")
                rgb = img.convert("RGB")
            else:
                alpha = None
                rgb = img.convert("RGB")

            if rgb.mode != "RGB" or rgb.width < 2 or rgb.height < 2:
                return file_bytes

            if transform is not None:
                rgb = transform(rgb)
            if rgb is None:
                return file_bytes
            if rgb.mode != "RGB":
                rgb = rgb.convert("RGB")

            if alpha is not None and alpha.size == rgb.size:
                rgb.putalpha(alpha)
            out_img = rgb

            extra = {"icc_profile": icc} if icc else {}
            if exif_bytes:
                extra["exif"] = exif_bytes
            lossy = {"xmp": xmp} if xmp else {}
            output = io.BytesIO()
            kind = {".jpg": ".jpg", ".webp": ".webp"}.get(target or "", ext)
            q = max(40, min(100, int(quality))) if (quality and target) else 92

            if kind in {".jpg", ".jpeg", ".heic", ".heif"}:
                if out_img.mode != "RGB":
                    background = Image.new("RGB", out_img.size, (255, 255, 255))
                    background.paste(out_img, mask=out_img.getchannel("A"))
                    out_img = background
                out_img.save(output, format="JPEG", quality=q, optimize=True, progressive=True, **extra, **lossy)

            elif kind == ".png":
                out_img.save(output, format="PNG", optimize=True, compress_level=6, **extra)

            elif kind == ".webp":
                out_img.save(output, format="WEBP", quality=q, method=4, **extra, **lossy)

            elif kind in {".tif", ".tiff"}:
                out_img.save(output, format="TIFF", compression="tiff_deflate", **({"icc_profile": icc} if icc else {}))

            elif kind == ".avif":
                out_img.save(output, format="AVIF", quality=85, **extra)

            else:
                return file_bytes

            data = output.getvalue()
            return data if data else file_bytes

    except Exception:
        return file_bytes
