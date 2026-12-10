# AIM-GENESIS – jelszóval védett projektoldal

Az oldal: https://fecoaiall.github.io/aim-genesis/

A `docs/` mappa tartalma titkosított (AES-256-GCM; a kulcs a jelszóból PBKDF2-HMAC-SHA256-tal, 600 000 körrel készül).
A jelszó és a titkosítatlan forrásállományok **nincsenek** ebben a tárolóban.

## Újraépítés

```
SITE_PASSWORD='…' python3 tools/build_site.py <forrásmappa>
```

A forrásmappa a közzéteendő állományokat tartalmazza (nyitófilm 720p és 1080p, dashboard HTML); az oldal szerkezetét a `tools/site.json` írja le.
A GitHub Pages a `main` ág `/docs` mappájából szolgál ki.
