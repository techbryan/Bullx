"""Bullx icon die — cuts the bull mark and packs it into every icon slot the build reads.

Geometry is right-half only; the left half is mirrored at x = S - x so the
mark stays pixel-symmetric. Facets are two-tone: base polygon, then a lighter
or darker polygon composited through the base alpha so tones never spill
onto the black field.
"""
from PIL import Image, ImageDraw, ImageChops, ImageFont
import os

S = 1024
BLACK = (0, 0, 0, 255)
HEAD_RED = (214, 17, 45, 255)
HORN_RED = (198, 14, 40, 255)
HORN_HI = (243, 44, 74, 255)
HORN_DK = (133, 8, 26, 255)
PLATE_DK = (150, 10, 30, 255)
GLINT = (120, 8, 24, 255)
WHITE = (242, 242, 242, 255)
X_RED = (224, 27, 49, 255)

HERE = os.path.dirname(os.path.abspath(__file__))
ZUKI = os.path.join(HERE, "Electron-UI", "Zuki")


def mirror(pts):
    return [(S - x, y) for x, y in reversed(pts)]


def shape(img, pts, base, hi=None, hi_pts=None, dk=None, dk_pts=None):
    """Draw one facetted polygon (and its mirror) onto img."""
    for half in (0, 1):
        mp = (lambda pp: mirror(pp)) if half else (lambda pp: pp)
        layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        ld = ImageDraw.Draw(layer)
        ld.polygon(mp(pts), fill=base)
        base_mask = layer.getchannel("A")
        if hi_pts and hi:
            hl = Image.new("RGBA", (S, S), (0, 0, 0, 0))
            ImageDraw.Draw(hl).polygon(mp(hi_pts), fill=hi)
            both = ImageChops.multiply(hl.getchannel("A"), base_mask)
            layer = Image.composite(hl, layer, both)
        if dk_pts and dk:
            dl = Image.new("RGBA", (S, S), (0, 0, 0, 0))
            ImageDraw.Draw(dl).polygon(mp(dk_pts), fill=dk)
            both = ImageChops.multiply(dl.getchannel("A"), base_mask)
            layer = Image.composite(dl, layer, both)
        img.alpha_composite(layer)


def cut(img, pts):
    """Black cut (chevron, split, eye) — applied to both halves."""
    d = ImageDraw.Draw(img)
    for p in (pts, mirror(pts)):
        d.polygon(p, fill=BLACK)


# --- right-half geometry -----------------------------------------------------
HORN = [(566, 318), (702, 168), (897, 86), (858, 178), (700, 252), (602, 400)]
HORN_HI_PTS = [(566, 318), (702, 168), (897, 86), (848, 138), (700, 224), (584, 352)]
HORN_DK_PTS = [(602, 400), (700, 252), (858, 178), (846, 214), (702, 290), (614, 416)]

WING = [(622, 452), (826, 434), (880, 478), (824, 518), (614, 506)]
WING_DK = [(614, 500), (826, 512), (880, 478), (852, 522), (640, 534), (612, 522)]

HEAD = [
    (512, 232), (568, 262), (618, 348), (638, 452),
    (610, 545), (572, 600), (556, 660), (546, 706), (512, 730),
]
HEAD_DK = [(598, 520), (610, 545), (572, 600), (556, 660), (546, 706), (512, 730), (512, 610)]

CHEV1 = [(512, 252), (584, 336), (556, 354), (512, 302)]
CHEV2 = [(512, 336), (576, 414), (548, 430), (512, 384)]
SPLIT = [(508, 240), (516, 240), (516, 668), (508, 668)]
EYE = [(548, 452), (620, 434), (626, 472), (552, 490)]
EYE_IN = [(558, 458), (610, 445), (613, 458), (560, 472)]
JAW_CUT = [(512, 588), (578, 556), (584, 584), (512, 618)]
NOSTRIL = [(526, 636), (550, 624), (554, 664), (528, 672)]

img = Image.new("RGBA", (S, S), BLACK)

# horns sit behind the skull
shape(img, HORN, HORN_RED, hi=HORN_HI, hi_pts=HORN_HI_PTS, dk=HORN_DK, dk_pts=HORN_DK_PTS)
# side plates sit behind the skull too
shape(img, WING, HEAD_RED, dk=PLATE_DK, dk_pts=WING_DK)
# skull
shape(img, HEAD, HEAD_RED, dk=PLATE_DK, dk_pts=HEAD_DK)

# black cuts on top
for pts in (CHEV1, CHEV2, SPLIT, EYE, JAW_CUT, NOSTRIL):
    cut(img, pts)
# red glint inside each eye
glint = Image.new("RGBA", (S, S), (0, 0, 0, 0))
ImageDraw.Draw(glint).polygon(EYE_IN, fill=GLINT)
img.alpha_composite(glint)

# --- wordmark: BULL white, X red, stretched wide like the mark --------------
font_path = r"C:\Windows\Fonts\ariblk.ttf"
if not os.path.exists(font_path):
    font_path = r"C:\Windows\Fonts\impact.ttf"
font = ImageFont.truetype(font_path, 190)

text_layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
td = ImageDraw.Draw(text_layer)
b_box = td.textbbox((0, 0), "BULL", font=font)
b_w = b_box[2] - b_box[0]
x_box = td.textbbox((0, 0), "X", font=font)
x_w = x_box[2] - x_box[0]
gap = 6
total = b_w + gap + x_w
td.text(((S - total) // 2 - b_box[0], 780 - b_box[1]), "BULL", font=font, fill=WHITE)
td.text(((S - total) // 2 + b_w + gap - x_box[0], 780 - x_box[1]), "X", font=font, fill=X_RED)

# stretch horizontally to the mark's wide stance, keep proportions of the glyphs
bbox = text_layer.getbbox()
text_layer = text_layer.crop(bbox)
target_w = 860
new_h = max(1, round(text_layer.height * target_w / text_layer.width))
text_layer = text_layer.resize((target_w, new_h), Image.LANCZOS)
img.alpha_composite(text_layer, ((S - target_w) // 2, 990 - new_h))

# --- ship it ----------------------------------------------------------------
master = os.path.join(HERE, "bullx-icon.png")
img.save(master)

os.makedirs(os.path.join(ZUKI, "resources"), exist_ok=True)
os.makedirs(os.path.join(ZUKI, "build"), exist_ok=True)
img.save(os.path.join(ZUKI, "resources", "icon.png"))
img.save(os.path.join(ZUKI, "build", "icon.png"))
img.save(
    os.path.join(ZUKI, "build", "icon.ico"),
    format="ICO",
    sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
)

print("master :", master)
print("png    :", os.path.join(ZUKI, "build", "icon.png"))
print("ico    :", os.path.join(ZUKI, "build", "icon.ico"))
