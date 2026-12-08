"""Generate Ocra's theme-aware vector and desktop assets. Requires Pillow for raster output.

Run from any directory: python scripts/generate_logo.py
The original two-part silhouette is retained on a transparent background.
"""
from pathlib import Path
import re
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / 'ui' / 'public'
TOP = 'M 187,314 L 454,436 C 493,455 530,496 550,544 L 520,562 C 504,526 481,497 454,474 C 412,438 353,431 299,449 C 285,454 274,459 266,466 L 258,455 C 259,440 259,421 257,407 C 255,393 249,385 237,379 L 171,350 Z'
BOTTOM = 'M 343,456 C 366,454 394,458 412,466 C 394,472 385,488 385,512 C 385,538 395,565 411,580 C 424,592 444,592 461,580 L 550,682 L 550,701 L 240,701 C 242,687 247,673 257,666 C 261,663 266,662 273,662 L 361,662 C 379,662 389,650 389,636 C 389,628 386,621 381,614 C 356,580 341,531 340,486 C 340,471 341,461 343,456 Z'
PALETTES = {
    'light': {'top': ('#287ab8', '#14518c'), 'bottom': ('#236aab', '#123f72')},
    'dark': {'top': ('#bce6ff', '#68b7f2'), 'bottom': ('#82cafa', '#4d9cdb')},
}


def vector(palette):
    gradients = ''.join(f'<linearGradient id="{key}" x1="0" y1="0" x2="0.8" y2="1"><stop stop-color="{colors[0]}"/><stop offset="1" stop-color="{colors[1]}"/></linearGradient>' for key, colors in palette.items())
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">
<defs>{gradients}</defs>
<g transform="translate(256 256) scale(1.16) translate(-360.5 -507.5)"><path d="{TOP}" fill="url(#top)"/><path d="{BOTTOM}" fill="url(#bottom)"/></g>
</svg>'''


def points(data):
    tokens = re.findall(r'[MLCZ]|-?\d+(?:\.\d+)?', data)
    cursor = 0
    current = (0, 0)
    result = []
    while cursor < len(tokens):
        command = tokens[cursor]
        cursor += 1
        if command == 'Z':
            break
        count = 6 if command == 'C' else 2
        values = list(map(float, tokens[cursor:cursor + count]))
        cursor += count
        if command == 'C':
            x0, y0 = current
            x1, y1, x2, y2, x3, y3 = values
            for step in range(1, 33):
                t = step / 32
                u = 1 - t
                result.append((u**3*x0+3*u*u*t*x1+3*u*t*t*x2+t**3*x3, u**3*y0+3*u*u*t*y1+3*u*t*t*y2+t**3*y3))
            current = (x3, y3)
        else:
            current = tuple(values)
            result.append(current)
    return [((x - 360.5) * 1.16 + 256, (y - 507.5) * 1.16 + 256) for x, y in result]


def gradient(colors, size):
    rgb = [tuple(bytes.fromhex(color[1:])) for color in colors]
    image = Image.new('RGBA', (size, size))
    draw = ImageDraw.Draw(image)
    for y in range(size):
        t = y / (size - 1)
        color = tuple(round(a * (1 - t) + b * t) for a, b in zip(*rgb)) + (255,)
        draw.line((0, y, size, y), fill=color)
    return image


def raster(palette):
    scale = 4
    size = 512 * scale
    image = Image.new('RGBA', (size, size))
    for data, key in [(TOP, 'top'), (BOTTOM, 'bottom')]:
        mask = Image.new('L', (size, size))
        ImageDraw.Draw(mask).polygon([(round(x * scale), round(y * scale)) for x, y in points(data)], fill=255)
        image.paste(gradient(palette[key], size), (0, 0), mask)
    return image.resize((512, 512), Image.Resampling.LANCZOS)


def main():
    PUBLIC.mkdir(parents=True, exist_ok=True)
    for mode, palette in PALETTES.items():
        (PUBLIC / f'logo-{mode}.svg').write_text(vector(palette), encoding='utf-8')
        raster(palette).save(PUBLIC / f'logo-{mode}.png')
    (PUBLIC / 'logo.svg').write_text(vector(PALETTES['light']), encoding='utf-8')
    image = raster(PALETTES['light'])
    image.save(PUBLIC / 'logo.png')
    for target in [ROOT / 'build' / 'icon.ico', ROOT / 'backend' / 'launcher' / 'OcraLauncher.ico']:
        target.parent.mkdir(parents=True, exist_ok=True)
        image.save(target, format='ICO', sizes=[(size, size) for size in (16, 24, 32, 48, 64, 128, 256)])
    image.save(ROOT / 'build' / 'icon.png')
    print('Generated light/dark SVGs and PNGs, plus desktop PNG/ICO assets.')


if __name__ == '__main__':
    main()
