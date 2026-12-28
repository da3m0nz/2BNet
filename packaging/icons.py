"""Regenerates the derived icons from assets/icon.png (square, 1024px or more)."""
from PIL import Image

src = Image.open("assets/icon.png").convert("RGBA")
src.resize((128, 128), Image.LANCZOS).save("ui/icon.png")
src.resize((256, 256), Image.LANCZOS).save("assets/icon-256.png")
