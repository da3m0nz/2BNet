"""Regenerates the derived icons from assets/icon.png, a 1024px render of assets/icon.svg."""
from PIL import Image

src = Image.open("assets/icon.png").convert("RGBA")
src.resize((256, 256), Image.LANCZOS).save("assets/icon-256.png")
# macOS icons keep a transparent margin, so they match their neighbours in size.
mac = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
mac.paste(src.resize((824, 824), Image.LANCZOS), (100, 100))
mac.save("assets/icon-mac.png")
