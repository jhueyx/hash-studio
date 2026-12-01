"""Assemble index.html from src/. Run: python3 build.py && node src/test.js"""
from pathlib import Path
src = Path(__file__).parent / 'src'
r = lambda f: (src / f).read_text()
core = r('core.js').split('// --- node export ---')[0]
words = r('words.txt').strip()  # 4,096 common English words for passphrases
# Offline support: registers sw.js (cache in sw.js; bump its VERSION when non-HTML files change).
SW = "<script>if('serviceWorker' in navigator)addEventListener('load',()=>navigator.serviceWorker.register('sw.js').catch(()=>{}));</script>"
html = ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="theme-color" content="#0B0B0B"><meta name="description" content="UUID v4/v7, MD5/SHA checksums, Base64/URL/hex encoding, JWT decoding, password and key generation, and timestamp and number conversion. Runs entirely in your browser.">'
        f'<link rel="icon" href="{r("icon.txt")}"><title>Hash Studio | HueyVentures</title><link rel="manifest" href="manifest.webmanifest"><link rel="apple-touch-icon" href="apple-touch-icon.png"><style>{r("base.css")}{r("extra.css")}</style>'
        + r('body.html').replace('__LOGO__', r('logo.txt'))
        + f'<script>\nconst WORDS = "{words}".split(" ");\n{core}\n{r("app.js")}</script>{SW}</html>\n')
(Path(__file__).parent / 'index.html').write_text(html)
print(f'index.html: {len(html):,} bytes')
