"""Filtres photo des membres (noir et blanc, rétro, vintage…) et mode Document.

Les filtres utilisent exactement les mêmes formules que l'aperçu du navigateur (fichier static/js/filtres.js) :
ce que la personne voit avant l'envoi est ce que le lien montrera.

Chaque filtre est une suite d'opérations simples, dosée par une intensité de 0 à 100 % :
- matrices de couleur (niveaux de gris, sépia, saturation, rotation de teinte), luminosité, contraste ;
- un voile de couleur en « produit » (teinte chaude ou froide) ;
- un vignettage (coins assombris).
"""
from __future__ import annotations

import math

import numpy as np
from PIL import Image

FILTERS: dict[str, dict] = {
    "noir_blanc": {"label": "Noir et blanc", "ops": [("grayscale", 1.0), ("contrast", 1.05)]},
    "dramatique": {"label": "Dramatique", "ops": [("grayscale", 1.0), ("contrast", 1.6), ("brightness", 0.95)]},
    "retro": {"label": "Rétro", "ops": [("sepia", 0.85), ("contrast", 1.05), ("brightness", 1.02)]},
    "vintage": {"label": "Vintage", "ops": [("sepia", 0.4), ("saturate", 0.8), ("contrast", 0.9), ("brightness", 1.06)],
                "vignette": 0.45},
    "intense": {"label": "Intense", "ops": [("contrast", 1.25), ("saturate", 1.7)]},
    "chaud": {"label": "Chaud", "ops": [("saturate", 1.15), ("brightness", 1.04)], "tint": ((255, 214, 170), 0.35)},
    "froid": {"label": "Froid", "ops": [("saturate", 0.95), ("brightness", 1.06)], "tint": ((170, 205, 255), 0.35)},
    "doux": {"label": "Doux", "ops": [("brightness", 1.08), ("contrast", 0.88), ("saturate", 0.9)]},
}

DOCUMENT = "document"
DOCUMENT_MODES = ("couleur", "gris", "scan", "telle")   # « telle » : redressée, sans retouche
# Sans compte : les filtres les plus simples, libres. La numérisation, elle, compte comme une option avancée.
BASIC_FILTERS = ("noir_blanc", "chaud", "froid")


def parse_filter(name: str | None) -> str:
    name = (name or "").strip().lower()
    return name if name in FILTERS or name == DOCUMENT else ""


def parse_strength(value, default: int = 100) -> int:
    try:
        return max(0, min(100, int(value)))
    except (TypeError, ValueError):
        return default


# ------------------------------------------------------------------ matrices (spécification des filtres CSS)

def _matrix(op: str, amount: float) -> np.ndarray | None:
    if op == "grayscale":
        a = 1 - amount
        return np.array([
            [0.2126 + 0.7874 * a, 0.7152 - 0.7152 * a, 0.0722 - 0.0722 * a],
            [0.2126 - 0.2126 * a, 0.7152 + 0.2848 * a, 0.0722 - 0.0722 * a],
            [0.2126 - 0.2126 * a, 0.7152 - 0.7152 * a, 0.0722 + 0.9278 * a]])
    if op == "sepia":
        a = 1 - amount
        return np.array([
            [0.393 + 0.607 * a, 0.769 - 0.769 * a, 0.189 - 0.189 * a],
            [0.349 - 0.349 * a, 0.686 + 0.314 * a, 0.168 - 0.168 * a],
            [0.272 - 0.272 * a, 0.534 - 0.534 * a, 0.131 + 0.869 * a]])
    if op == "saturate":
        s = amount
        return np.array([
            [0.213 + 0.787 * s, 0.715 - 0.715 * s, 0.072 - 0.072 * s],
            [0.213 - 0.213 * s, 0.715 + 0.285 * s, 0.072 - 0.072 * s],
            [0.213 - 0.213 * s, 0.715 - 0.715 * s, 0.072 + 0.928 * s]])
    if op == "hue":
        c, s = math.cos(math.radians(amount)), math.sin(math.radians(amount))
        return np.array([
            [0.213 + c * 0.787 - s * 0.213, 0.715 - c * 0.715 - s * 0.715, 0.072 - c * 0.072 + s * 0.928],
            [0.213 - c * 0.213 + s * 0.143, 0.715 + c * 0.285 + s * 0.140, 0.072 - c * 0.072 - s * 0.283],
            [0.213 - c * 0.213 - s * 0.787, 0.715 - c * 0.715 + s * 0.715, 0.072 + c * 0.928 + s * 0.072]])
    return None


def _scaled(op: str, value: float, t: float) -> float:
    """Intensité t (0..1) : on part de « aucun effet » vers la valeur du filtre."""
    if op in ("grayscale", "sepia", "hue"):
        return value * t
    return 1 + (value - 1) * t


def apply_filter_array(rgb: np.ndarray, name: str, strength: int = 100) -> np.ndarray:
    """``rgb`` : tableau float32 (h, w, 3) entre 0 et 1. Renvoie un nouveau tableau, mêmes bornes."""
    spec = FILTERS.get(name)
    t = max(0, min(100, int(strength))) / 100
    if not spec or t <= 0:
        return rgb
    out = rgb.astype(np.float32, copy=True)
    for op, value in spec["ops"]:
        amount = _scaled(op, value, t)
        if op in ("grayscale", "sepia", "saturate", "hue"):
            out = out @ _matrix(op, amount).T.astype(np.float32)
        elif op == "brightness":
            out = out * amount
        elif op == "contrast":
            out = (out - 0.5) * amount + 0.5
        np.clip(out, 0, 1, out=out)
    if "tint" in spec:
        color, k = spec["tint"]
        k *= t
        tint = np.array(color, dtype=np.float32) / 255
        out = out * (1 - k + k * tint)
    if "vignette" in spec:
        v = spec["vignette"] * t
        h, w = out.shape[:2]
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
        d = np.sqrt(((xx + 0.5 - w / 2) / (w / 2)) ** 2 + ((yy + 0.5 - h / 2) / (h / 2)) ** 2) / math.sqrt(2)
        alpha = v * np.clip((d - 0.55) / 0.45, 0, 1)
        out = out * (1 - alpha[..., None])
    return np.clip(out, 0, 1)


def apply_filter(img: Image.Image, name: str, strength: int = 100) -> Image.Image:
    if name not in FILTERS:
        return img
    arr = np.asarray(img.convert("RGB"), dtype=np.float32) / 255
    out = apply_filter_array(arr, name, strength)
    return Image.fromarray((out * 255 + 0.5).astype(np.uint8), "RGB")


# ------------------------------------------------------------------ mode Document

def _cv2():
    import cv2  # fourni avec NudeNet
    return cv2


def _order(pts: np.ndarray) -> np.ndarray:
    """Haut-gauche, haut-droit, bas-droit, bas-gauche."""
    pts = np.asarray(pts, dtype=np.float32).reshape(4, 2)
    s = pts.sum(axis=1)
    d = np.diff(pts, axis=1).ravel()
    return np.array([pts[np.argmin(s)], pts[np.argmin(d)], pts[np.argmax(s)], pts[np.argmax(d)]], dtype=np.float32)


def default_corners() -> list[list[float]]:
    return [[0.05, 0.05], [0.95, 0.05], [0.95, 0.95], [0.05, 0.95]]


def detect_corners(img: Image.Image) -> tuple[list[list[float]], bool]:
    """Coins de la feuille, en proportions (0..1) de l'image. (coins, trouvés ?)

    Deux méthodes, la plus grande page plausible l'emporte :
    - les contours (bords nets de la page, quelle que soit sa couleur) ;
    - la zone claire et peu colorée d'une feuille posée sur un fond plus sombre (marche même si
      un bord est dans l'ombre ou touche le bord de la photo).
    Un coin plié ou arrondi donne plus de 4 côtés : on prolonge les côtés voisins pour retrouver le vrai coin."""
    cv2 = _cv2()
    rgb = np.asarray(img.convert("RGB"))
    h, w = rgb.shape[:2]
    scale = 800 / max(h, w) if max(h, w) > 800 else 1.0
    small = cv2.resize(rgb, (max(1, int(w * scale)), max(1, int(h * scale))), interpolation=cv2.INTER_AREA)
    sh, sw = small.shape[:2]
    gray = cv2.GaussianBlur(cv2.cvtColor(small, cv2.COLOR_RGB2GRAY), (5, 5), 0)
    candidates = []

    for lo, hi in ((30, 90), (50, 150), (75, 200)):
        edges = cv2.dilate(cv2.Canny(gray, lo, hi), np.ones((3, 3), np.uint8), iterations=2)
        contours, _ = cv2.findContours(edges, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
        for c in sorted(contours, key=cv2.contourArea, reverse=True)[:8]:
            area = cv2.contourArea(c)
            if area < 0.15 * sw * sh:
                break
            quad = _page_quad(c, area, sw, sh)
            if quad is not None:
                candidates.append(quad)

    hsv = cv2.cvtColor(small, cv2.COLOR_RGB2HSV)
    white = np.clip(hsv[..., 2].astype(np.int16) - hsv[..., 1].astype(np.int16) // 2, 0, 255).astype(np.uint8)
    white = cv2.GaussianBlur(white, (7, 7), 0)
    _, mask = cv2.threshold(white, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    k = max(5, min(sw, sh) // 30) | 1
    mask = cv2.morphologyEx(mask, cv2.MORPH_CLOSE, cv2.getStructuringElement(cv2.MORPH_RECT, (k, k)))   # texte bouché
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, np.ones((5, 5), np.uint8))
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    if contours:
        c = max(contours, key=cv2.contourArea)
        area = cv2.contourArea(c)
        if area >= 0.15 * sw * sh:
            quad = _page_quad(c, area, sw, sh, from_mask=True)
            if quad is not None:
                candidates.append(quad)

    if not candidates:
        return default_corners(), False
    best = max(candidates, key=lambda q: cv2.contourArea(q.reshape(4, 1, 2).astype(np.float32)))
    pts = _order(best)
    return [[round(min(max(float(x) / sw, 0.0), 1.0), 4), round(min(max(float(y) / sh, 0.0), 1.0), 4)] for x, y in pts], True


def _page_quad(contour, area: float, sw: int, sh: int, from_mask: bool = False):
    """Quadrilatère plausible pour une page (4 coins), ou None."""
    cv2 = _cv2()
    hull = cv2.convexHull(contour)
    hull_area = cv2.contourArea(hull)
    if hull_area <= 0 or (not from_mask and area / hull_area < 0.85):
        return None
    peri = cv2.arcLength(hull, True)
    for eps in (0.01, 0.015, 0.02, 0.03, 0.04, 0.05):
        poly = cv2.approxPolyDP(hull, eps * peri, True).reshape(-1, 2).astype(np.float64)
        quad = _reduce_to_four(poly, sw, sh)
        if quad is None:
            continue
        quad_area = cv2.contourArea(quad.reshape(4, 1, 2).astype(np.float32))
        if not 0.15 * sw * sh <= quad_area <= 0.97 * sw * sh:
            continue
        if not 0.88 <= hull_area / quad_area <= 1.1:           # la forme est bien celle d'un quadrilatère
            continue
        if not _plausible_angles(quad):
            continue
        margin = 0.015
        touching = sum([quad[:, 0].min() <= margin * sw, quad[:, 0].max() >= (1 - margin) * sw,
                        quad[:, 1].min() <= margin * sh, quad[:, 1].max() >= (1 - margin) * sh])
        if touching >= 3:                                       # c'est le fond de la photo, pas une page
            continue
        return quad
    return None


def _reduce_to_four(poly, sw: int, sh: int):
    """Ramène un polygone convexe à 4 coins : le plus petit côté (coin plié, arrondi) est retiré en
    prolongeant ses deux côtés voisins jusqu'à leur croisement."""
    poly = [np.asarray(p, dtype=np.float64) for p in poly]
    while len(poly) > 4:
        n = len(poly)
        i = min(range(n), key=lambda k: np.linalg.norm(poly[(k + 1) % n] - poly[k]))
        a, b = poly[(i - 1) % n], poly[i]                       # côté d'avant
        c, d = poly[(i + 1) % n], poly[(i + 2) % n]             # côté d'après
        r, t = b - a, d - c
        den = r[0] * t[1] - r[1] * t[0]
        if abs(den) < 1e-9:
            return None
        u = ((c - a)[0] * t[1] - (c - a)[1] * t[0]) / den
        x = a + u * r
        if not (-0.1 * sw <= x[0] <= 1.1 * sw and -0.1 * sh <= x[1] <= 1.1 * sh):
            return None
        poly = [x if k == i else poly[k] for k in range(n) if k != (i + 1) % n]
    return np.array(poly) if len(poly) == 4 else None


def _plausible_angles(quad) -> bool:
    """Angles d'une page photographiée de biais : entre 45° et 135°."""
    for k in range(4):
        p, q, r = quad[k - 1], quad[k], quad[(k + 1) % 4]
        v1, v2 = p - q, r - q
        cos = float(np.dot(v1, v2) / max(np.linalg.norm(v1) * np.linalg.norm(v2), 1e-9))
        if not -0.71 <= cos <= 0.71:
            return False
    return True


def parse_corners(value) -> list[list[float]] | None:
    """« x1,y1,x2,y2,x3,y3,x4,y4 » en proportions -> 4 coins, ou None si invalide."""
    try:
        nums = [float(v) for v in str(value or "").replace(";", ",").split(",") if v.strip() != ""]
    except ValueError:
        return None
    if len(nums) != 8 or any(math.isnan(n) or n < -0.05 or n > 1.05 for n in nums):
        return None
    pts = [[min(max(nums[i], 0.0), 1.0), min(max(nums[i + 1], 0.0), 1.0)] for i in range(0, 8, 2)]
    ordered = _order(np.array(pts))
    cv2 = _cv2()
    if cv2.contourArea(ordered.reshape(4, 1, 2)) < 0.01:   # coins presque alignés : rien d'exploitable
        return None
    return [[float(x), float(y)] for x, y in ordered]


def straighten(img: Image.Image, corners: list[list[float]], mode: str = "scan", max_side: int = 3000) -> Image.Image:
    """Redresse la page délimitée par ``corners`` (proportions) et la rend lisible selon ``mode``."""
    cv2 = _cv2()
    rgb = np.asarray(img.convert("RGB"))
    h, w = rgb.shape[:2]
    src = _order(np.array([[x * w, y * h] for x, y in corners], dtype=np.float32))
    # on rentre très légèrement vers l'intérieur : pas de liseré de table sur les bords
    src = src + (src.mean(axis=0) - src) * 0.008
    tl, tr, br, bl = src
    out_w = int(max(np.linalg.norm(tr - tl), np.linalg.norm(br - bl)))
    out_h = int(max(np.linalg.norm(bl - tl), np.linalg.norm(br - tr)))
    ratio = min(1.0, max_side / max(out_w, out_h, 1))
    out_w, out_h = max(16, int(out_w * ratio)), max(16, int(out_h * ratio))
    dst = np.array([[0, 0], [out_w - 1, 0], [out_w - 1, out_h - 1], [0, out_h - 1]], dtype=np.float32)
    page = cv2.warpPerspective(rgb, cv2.getPerspectiveTransform(src, dst), (out_w, out_h),
                               flags=cv2.INTER_CUBIC, borderMode=cv2.BORDER_REPLICATE)
    mode = mode if mode in DOCUMENT_MODES else "scan"
    if mode == "telle":   # page colorée ou foncée : on la redresse sans toucher aux couleurs
        return Image.fromarray(page, "RGB")
    # Ombres et lumière inégale corrigées d'un seul geste, sans « blanchir » les photos, logos
    # et aplats imprimés sur la page (l'éclairage est mesuré sur le papier seulement).
    lum = cv2.cvtColor(page, cv2.COLOR_RGB2GRAY).astype(np.float32)
    light = _paper_light(lum)
    level = float(np.median(light))
    target = 250.0 if level >= 140 else level        # page foncée : on égalise sans éclaircir
    gain = np.clip(target / light, 0.7, 3.0)
    if mode == "couleur":
        rgb = page.astype(np.float32) * gain[..., None]
        paper = (lum * gain) > 235
        if paper.sum() > 500:                        # papier crème ou bleuté : ramené au blanc
            balance = np.clip(250.0 / np.maximum(np.median(rgb[paper], axis=0), 1), 0.85, 1.2)
            rgb *= balance
        return Image.fromarray(np.clip(rgb, 0, 255).astype(np.uint8), "RGB")
    gray = np.clip(lum * gain, 0, 255)
    if mode == "scan":
        # papier blanc, texte noir et net, sans perdre les traits fins ni les photos
        gray = np.clip(gray + 0.6 * (gray - cv2.GaussianBlur(gray, (0, 0), 1.0)), 0, 255)
        gray = 255 * np.clip((gray - 60) / (232 - 60), 0, 1) ** 1.3
    else:
        low = min(float(np.percentile(gray, 0.5)), 60.0)
        gray = (gray - low) * 255 / max(1.0, 250 - low)
    return Image.fromarray(np.clip(gray, 0, 255).astype(np.uint8), "L").convert("RGB")


def suggest_mode(img: Image.Image, corners: list[list[float]]) -> str:
    """Rendu conseillé : « scan » pour une feuille claire, « telle » pour une page foncée ou colorée
    (le nettoyage du fond suppose du papier clair et blanchirait une page colorée)."""
    page = np.asarray(straighten(img, corners, "telle", max_side=400), dtype=np.float32)
    top, low = page.max(axis=2), page.min(axis=2)
    saturation = (top - low) / np.maximum(top, 1) * 255
    return "scan" if np.median(top) >= 150 and np.median(saturation) <= 70 else "telle"


def _paper_light(lum: np.ndarray) -> np.ndarray:
    """Éclairage de la feuille : surface douce ajustée sur les zones de papier seulement (le texte, les photos
    et les aplats imprimés sont écartés), pour corriger les ombres sans abîmer le contenu de la page."""
    cv2 = _cv2()
    h, w = lum.shape
    k = 160.0 / max(h, w)
    small = cv2.resize(lum, (max(8, int(w * k)), max(8, int(h * k))), interpolation=cv2.INTER_AREA)
    sh, sw = small.shape
    paper = (small >= cv2.dilate(small, np.ones((9, 9), np.uint8)) * 0.9) & (small >= np.percentile(small, 50) * 0.8)
    yy, xx = np.mgrid[0:sh, 0:sw].astype(np.float32)
    xx, yy = xx / sw - .5, yy / sh - .5
    terms = lambda x, y: np.stack([np.ones_like(x), x, y, x * x, x * y, y * y], axis=-1)
    a, z = terms(xx[paper], yy[paper]), small[paper]
    if z.size < 30:
        return np.full_like(lum, max(1.0, float(np.percentile(lum, 95))))
    coef = np.linalg.lstsq(a, z, rcond=None)[0]
    for _ in range(2):                                # on écarte ce qui est plus sombre que le papier
        keep = z > a @ coef - 25
        if keep.sum() < 30:
            break
        coef = np.linalg.lstsq(a[keep], z[keep], rcond=None)[0]
    surface = (terms(xx, yy) @ coef).astype(np.float32)
    surface = cv2.resize(surface, (w, h), interpolation=cv2.INTER_LINEAR)
    return np.clip(surface, max(1.0, float(np.percentile(lum, 99)) * 0.35), 255)


def to_pdf_bytes(img: Image.Image, dpi: int = 150) -> bytes:
    """La page en PDF au format A4 (portrait ou paysage selon la page), centrée avec une petite marge."""
    import io
    landscape = img.width > img.height
    a4_w, a4_h = (297, 210) if landscape else (210, 297)
    page_w, page_h = int(a4_w / 25.4 * dpi), int(a4_h / 25.4 * dpi)
    margin = int(8 / 25.4 * dpi)
    fit = min((page_w - 2 * margin) / img.width, (page_h - 2 * margin) / img.height)
    content = img.convert("RGB").resize((max(1, int(img.width * fit)), max(1, int(img.height * fit))), Image.LANCZOS)
    sheet = Image.new("RGB", (page_w, page_h), (255, 255, 255))
    sheet.paste(content, ((page_w - content.width) // 2, (page_h - content.height) // 2))
    buf = io.BytesIO()
    sheet.save(buf, "PDF", resolution=dpi)
    return buf.getvalue()


def parse_crop(value):
    """« x,y,l,h » en proportions de la photo (0 à 1) → tuple, ou None si absent, invalide ou inutile."""
    try:
        parts = [float(v) for v in str(value or "").split(",")]
    except ValueError:
        return None
    if len(parts) != 4 or any(v != v for v in parts):   # NaN
        return None
    x, y, w, h = parts
    if not (0 <= x < 1 and 0 <= y < 1 and 0.01 <= w <= 1 and 0.01 <= h <= 1):
        return None
    if x + w > 1.001 or y + h > 1.001:
        return None
    if x < 0.002 and y < 0.002 and w > 0.996 and h > 0.996:
        return None                                     # toute la photo : rien à recadrer
    return (x, y, min(w, 1 - x), min(h, 1 - y))
