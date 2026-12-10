#!/usr/bin/env python3
"""Jelszóval titkosított átadóoldal (GitHub Pages) – általános változat a skillhez (references/18_github_atadas.md).

    python3 tools/build_site.py --gen-password                         # új jelszó a képernyőre (SEHOL nem tárolja)
    SITE_PASSWORD='XXXX-XXXX-XXXX-XXXX' python3 tools/build_site.py <forrásmappa> [--config tools/site.json] [--out docs]

A <forrásmappa> a közzéteendő állományokat titkosítatlanul tartalmazza; ez a mappa NEM része a repónak, és a jelszó sem.
A jelszóból PBKDF2-vel (SHA-256, 600 000 kör) képzett mesterkulcs titkosítja az oldal tartalmát és az állományjegyzéket
(AES-256-GCM, hitelesített kiegészítő adattal). Minden állomány saját, a mesterkulcsból és a tartalmából HMAC-cal származtatott
kulcsot kap, és 1 MiB-os darabokban, darabonként hitelesítve titkosul (a böngésző folyamatosan bontja, nem kell egyben letölteni).
Változatlan állomány újraépítéskor bájtra azonos titkosított fájlt ad (a git csak a változást tölti fel).
Kimenet: <out>/index.html (belépőoldal + kliens), <out>/d/*.bin (titkosított adat), .nojekyll, robots.txt (noindex).

A site.json szerkezete (sablon: templates/site.json):
  {"title": {"hu": "...", "en": "..."}, "langs": ["hu", "en"], "salt": "<automatikusan>",
   "sections": [{"id": "bemutato", "title": {"hu": "Bemutató", "en": "Overview"}, "html": {"hu": "<p>…</p>", "en": "<p>…</p>"}}],
   "assets": [{"id": "dash", "glob": "*_dashboard_*.html", "mime": "text/html;charset=utf-8", "section": "anyagok",
               "label": {"hu": "Interaktív dashboard", "en": "Interactive dashboard"}, "view": true}]}
Minden asset globjára pontosan egy találat kell a forrásmappában (különben megáll – így nem kerül ki régi változat).
"""
from __future__ import annotations

import argparse, base64, glob, hashlib, hmac, html as H, json, os, re, secrets, sys
from pathlib import Path

CHUNK = 1 << 20
ITER = 600_000
AAD = b"szesite-payload-v1"


def norm(pw: str) -> bytes:
    return re.sub(r"[^A-Z0-9]", "", pw.upper()).encode()


def gen_password() -> str:
    abc = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"            # félreolvasható karakterek nélkül
    return "-".join("".join(secrets.choice(abc) for _ in range(4)) for _ in range(4))


def size_label(n: int, lang: str) -> str:
    s = f"{n / 1e6:.1f} MB" if n < 10e6 else f"{n / 1e6:.0f} MB"
    return s.replace(".", ",") if lang == "hu" else s


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("src", nargs="?")
    ap.add_argument("--config", default=str(Path(__file__).resolve().parent / "site.json"))
    ap.add_argument("--out", default=None, help="alapértelmezés: <a config mappájának szülője>/docs")
    ap.add_argument("--gen-password", action="store_true")
    a = ap.parse_args()
    if a.gen_password:
        print(gen_password()); return
    if not a.src:
        ap.error("add meg a forrásmappát")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        sys.exit("pip install cryptography")
    pw = os.environ.get("SITE_PASSWORD", "")
    if len(norm(pw)) < 12:
        sys.exit("A SITE_PASSWORD környezeti változóban legalább 12 betűből/számból álló jelszó kell (--gen-password).")
    src = Path(a.src).resolve()
    cfg_file = Path(a.config).resolve()
    cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    if "salt" not in cfg:
        cfg["salt"] = base64.b64encode(secrets.token_bytes(16)).decode()
        cfg_file.write_text(json.dumps(cfg, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    out = Path(a.out).resolve() if a.out else cfg_file.parent.parent / "docs"
    langs = cfg.get("langs") or ["hu"]
    master = hashlib.pbkdf2_hmac("sha256", norm(pw), base64.b64decode(cfg["salt"]), ITER, 32)

    (out / "d").mkdir(parents=True, exist_ok=True)
    keep, manifest = set(), {}
    for asset in cfg.get("assets", []):
        hits = sorted(glob.glob(str(src / asset["glob"])))
        if len(hits) != 1:
            sys.exit(f"{asset['id']}: a(z) {asset['glob']} mintára {len(hits)} találat van (pontosan 1 kell)")
        p = Path(hits[0]); data = p.read_bytes()
        if len(data) > 95e6:
            sys.exit(f"Túl nagy állomány a GitHubhoz (100 MB a határ): {p.name} ({len(data) / 1e6:.0f} MB) – darabold vagy tömörítsd.")
        digest = hashlib.sha256(data).hexdigest()
        key = hmac.new(master, f"file-key|{asset['id']}|{digest}".encode(), hashlib.sha256).digest()
        fname = hmac.new(master, f"file-name|{asset['id']}|{digest}".encode(), hashlib.sha256).hexdigest()[:24] + ".bin"
        target = out / "d" / fname
        keep.add(fname)
        if not target.exists():
            aes, n = AESGCM(key), max(1, -(-len(data) // CHUNK))
            with open(target.with_suffix(".part"), "wb") as fh:
                for i in range(n):
                    last = i == n - 1
                    fh.write(aes.encrypt(b"\0" * 8 + i.to_bytes(4, "big"), data[i * CHUNK:(i + 1) * CHUNK],
                                         i.to_bytes(4, "big") + (b"\1" if last else b"\0")))
            target.with_suffix(".part").rename(target)
        manifest[asset["id"]] = {"f": f"d/{fname}", "k": base64.b64encode(key).decode(), "s": len(data), "c": CHUNK,
                                 "t": asset.get("mime", "application/octet-stream"), "n": p.name,
                                 "label": asset.get("label", {"hu": p.name}), "section": asset.get("section"),
                                 "view": bool(asset.get("view")), "player": bool(asset.get("player")), "size": {L: size_label(len(data), L) for L in langs}}

    payload = {"title": cfg.get("title", {}), "langs": langs, "sections": cfg.get("sections", []), "assets": manifest}
    blob = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    nonce = secrets.token_bytes(12)
    pname = hmac.new(master, b"payload-name", hashlib.sha256).hexdigest()[:24] + ".bin"
    (out / "d" / pname).write_bytes(nonce + AESGCM(master).encrypt(nonce, blob, AAD))
    keep.add(pname)
    for old in (out / "d").iterdir():
        if old.name not in keep:
            old.unlink()
    gate_title = H.escape((cfg.get("title") or {}).get(langs[0], "Védett anyagoldal"))
    page = PAGE.replace("/*__CFG__*/", json.dumps({"salt": cfg["salt"], "it": ITER, "p": f"d/{pname}", "langs": langs}))
    page = page.replace("__GATE_TITLE__", gate_title)
    (out / "index.html").write_text(page, encoding="utf-8")
    (out / ".nojekyll").write_text("")
    (out / "robots.txt").write_text("User-agent: *\nDisallow: /\n")
    tot = sum(f.stat().st_size for f in (out / "d").iterdir())
    print(f"✓ {out} – {len(manifest)} titkosított állomány, {tot / 1e6:.1f} MB. A jelszót külön csatornán küldd el; a repóba NE kerüljön.")


PAGE = r"""<!DOCTYPE html>
<html lang="hu"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive"><meta name="referrer" content="no-referrer">
<title>__GATE_TITLE__ – védett anyagoldal</title>
<style>
:root{--navy:#242943;--cyan:#50ADC9;--cyand:#2F8FAE;--gold:#B5761A;--bg:#F3F5F9;--ink:#1B2033;--muted:#5D6478;--line:#DCE2EC;--side:260px}
*{box-sizing:border-box}body{margin:0;font:400 16px/1.6 Inter,"Segoe UI",system-ui,sans-serif;color:var(--ink);background:var(--bg)}
button{font:inherit;cursor:pointer}[hidden]{display:none!important}a{color:var(--cyand)}
.gate{min-height:100vh;display:grid;place-items:center;background:var(--navy);color:#fff;padding:24px}
.gate form{width:100%;max-width:440px}.gate h1{font-size:26px;margin:0 0 10px}.gate p{color:#C9D0E0}
.gate input{width:100%;font:500 18px/1.2 Inter,system-ui;letter-spacing:.06em;padding:12px;border-radius:8px;border:1.5px solid #56637A;background:#151A2B;color:#fff}
.gate .go{margin-top:12px;width:100%;border:0;border-radius:8px;background:var(--cyan);color:#06262A;font-weight:600;padding:12px}
.err{margin-top:12px;color:#F2C14E;min-height:1.5em}
.app{display:grid;grid-template-columns:var(--side) 1fr;min-height:100vh}
nav.side{background:var(--navy);color:#fff;padding:18px 14px;position:sticky;top:0;height:100vh;overflow-y:auto}
nav.side h2{font-size:17px;margin:0 0 14px;line-height:1.3}nav.side ul{list-style:none;margin:0;padding:0}
nav.side a{display:block;color:#E7EAF3;text-decoration:none;padding:8px 10px;border-radius:8px;white-space:normal;overflow-wrap:anywhere}
nav.side a.on,nav.side a:hover{background:rgba(80,173,201,.22);color:#fff}
.tools{display:flex;flex-wrap:wrap;gap:6px;margin-top:16px}.tools button{border:1px solid #56637A;background:none;color:#fff;border-radius:8px;padding:5px 10px;font-size:14px}
.tools button[aria-pressed=true]{background:var(--cyan);color:#06262A;border-color:var(--cyan)}
main{padding:28px 32px;max-width:980px}main section{display:none}main section.on{display:block}
.card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin:10px 0;display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center}
.card b{flex:1 1 240px}.card small{color:var(--muted)}.btn{border:1px solid var(--cyand);background:#fff;color:var(--cyand);border-radius:8px;padding:6px 12px}
.btn.pri{background:var(--cyand);color:#fff}
.player{background:#0b0e1a;border-radius:14px;overflow:hidden;margin:14px 0 6px;aspect-ratio:16/9;display:grid;place-items:center;color:#C9D0E0}
.player video{width:100%;height:100%;display:block;background:#0b0e1a}.snd{margin:0 0 16px;color:var(--muted)}
main h1{font-size:28px;line-height:1.25;margin:0 0 10px}
#toast{position:fixed;left:50%;bottom:20px;transform:translateX(-50%);background:var(--navy);color:#fff;padding:10px 16px;border-radius:10px;min-width:260px}
#toast i{display:block;height:4px;background:var(--cyan);border-radius:2px;margin-top:6px;width:0}
html.mob body{max-width:412px;margin:0 auto;border-left:1px solid var(--line);border-right:1px solid var(--line)}
html.mob .app{grid-template-columns:1fr}html.mob nav.side{position:static;height:auto}html.mob main{padding:18px 14px}
@media (max-width:760px){.app{grid-template-columns:1fr}nav.side{position:static;height:auto}main{padding:18px 14px}}
</style></head><body>
<div class="gate" id="gate"><form id="gf" autocomplete="off"><h1>__GATE_TITLE__</h1>
<p id="gp">Védett anyagoldal. Add meg a jelszót – kis- és nagybetű, kötőjel nem számít.</p>
<input id="pw" type="password" autocomplete="current-password" placeholder="jelszó" aria-label="Jelszó">
<button class="go" id="go" type="submit">Megnyitás</button><div class="err" id="err" role="alert"></div></form></div>
<div class="app" id="app" hidden><nav class="side" aria-label="Menü"><h2 id="ttl"></h2><ul id="menu"></ul>
<div class="tools"><button id="mob" aria-pressed="false">Mobilnézet</button><span id="langs"></span><button id="lock">Kilépés</button></div></nav>
<main id="page"></main></div><div id="toast" hidden><span id="tt"></span><i id="tbar"></i></div>
<script>
const CFG=/*__CFG__*/;const $=s=>document.querySelector(s);let DATA=null,LANG=CFG.langs[0];
const TX={hu:{dl:"Letöltés",view:"Megnyitás",dls:"Letöltések",bad:"Ez a jelszó nem nyitja az oldalt.",net:"Az oldal tartalma nem tölthető le.",fail:"Nem sikerült: "},
          en:{dl:"Download",view:"Open",dls:"Downloads",bad:"This password does not open the page.",net:"The page content could not be downloaded.",fail:"Failed: "}};
const T=k=>(TX[LANG]||TX.hu)[k], tr=o=>o&&typeof o==="object"?(o[LANG]||o.hu||""):(o||"");
const b64d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0)), b64e=u=>btoa(String.fromCharCode(...u));
const norm=pw=>pw.toUpperCase().replace(/[^A-Z0-9]/g,"");
async function derive(pw){const km=await crypto.subtle.importKey("raw",new TextEncoder().encode(norm(pw)),"PBKDF2",false,["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2",salt:b64d(CFG.salt),iterations:CFG.it,hash:"SHA-256"},km,256));}
async function openPayload(raw){const key=await crypto.subtle.importKey("raw",raw,"AES-GCM",false,["decrypt"]);
  const r=await fetch(CFG.p,{cache:"no-cache"});if(!r.ok)throw new Error("net");const buf=new Uint8Array(await r.arrayBuffer());
  const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:buf.subarray(0,12),additionalData:new TextEncoder().encode("szesite-payload-v1")},key,buf.subarray(12));
  return JSON.parse(new TextDecoder().decode(pt));}
function esc(s){return String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
function render(){const d=DATA;$("#ttl").textContent=tr(d.title);document.title=tr(d.title);
  const secs=d.sections.slice();if(Object.keys(d.assets).length&&!secs.some(s=>s.id==="letoltes"))secs.push({id:"letoltes",title:{hu:"Letöltések",en:"Downloads"},html:{}});
  $("#menu").innerHTML=secs.map(s=>`<li><a href="#${s.id}" data-s="${s.id}">${esc(tr(s.title))}</a></li>`).join("");
  $("#page").innerHTML=secs.map(s=>{const own=Object.entries(d.assets).filter(([k,a])=>a.section===s.id||(s.id==="letoltes"));const pl=own.filter(([k,a])=>a.player&&s.id!=="letoltes");
    return `<section id="${s.id}"><h1>${esc(tr(s.title))}</h1>${pl.map(([k,a])=>`<div class="player" data-p="${k}">${LANG==="en"?"Loading video…":"A videó betöltése…"}</div><p class="snd">🔊 ${LANG==="en"?"The video is narrated – please turn the sound on.":"A videó narrált – kérjük, kapcsolja be a hangot."}</p>`).join("")}${tr(s.html)}${own.map(([k,a])=>`<div class="card"><b>${esc(tr(a.label))}</b><small>${esc(a.n)} · ${esc(a.size[LANG]||a.size.hu||"")}</small>${a.view?`<button class="btn pri" data-a="${k}" data-m="view">${T("view")}</button>`:""}<button class="btn" data-a="${k}" data-m="dl">${T("dl")}</button></div>`).join("")}</section>`;}).join("");
  $("#langs").innerHTML=CFG.langs.length>1?CFG.langs.map(l=>`<button data-l="${l}" aria-pressed="${l===LANG}">${l.toUpperCase()}</button>`).join(""):"";
  document.querySelectorAll("[data-l]").forEach(b=>b.onclick=()=>{LANG=b.dataset.l;render();});
  document.querySelectorAll("[data-a]").forEach(b=>b.onclick=()=>act(b));go();players();}
const PURL={};async function players(){for(const e of document.querySelectorAll("[data-p]")){const id=e.dataset.p;try{if(!PURL[id])PURL[id]=URL.createObjectURL(await getBlob(id,f=>{e.textContent=(LANG==="en"?"Loading video… ":"A videó betöltése… ")+Math.round(f*100)+"%"}));const v=document.createElement("video");v.controls=true;v.playsInline=true;v.preload="metadata";v.src=PURL[id];e.textContent="";e.appendChild(v);}catch(x){e.textContent=T("fail")+DATA.assets[id].n;}}}
function go(){const id=(location.hash||"").slice(1)||(document.querySelector("#menu a")||{}).dataset?.s;
  document.querySelectorAll("main section").forEach(s=>s.classList.toggle("on",s.id===id));
  document.querySelectorAll("#menu a").forEach(a=>a.classList.toggle("on",a.dataset.s===id));window.scrollTo(0,0);}
window.addEventListener("hashchange",()=>DATA&&go());
async function getBlob(id,onp){const a=DATA.assets[id];const key=await crypto.subtle.importKey("raw",b64d(a.k),"AES-GCM",false,["decrypt"]);
  const res=await fetch(a.f);if(!res.ok)throw new Error("HTTP "+res.status);const rd=res.body.getReader(),CH=a.c+16,n=Math.max(1,Math.ceil(a.s/a.c)),total=a.s+n*16;
  let buf=new Uint8Array(0),idx=0,got=0;const parts=[];
  const dec=async(chunk,last)=>{const iv=new Uint8Array(12);new DataView(iv.buffer).setUint32(8,idx);const ad=new Uint8Array(5);new DataView(ad.buffer).setUint32(0,idx);ad[4]=last?1:0;
    parts.push(await crypto.subtle.decrypt({name:"AES-GCM",iv,additionalData:ad},key,chunk));idx++;};
  for(;;){const {done,value}=await rd.read();if(value){const nb=new Uint8Array(buf.length+value.length);nb.set(buf);nb.set(value,buf.length);buf=nb;got+=value.length;onp&&onp(Math.min(1,got/total));}
    while(buf.length>=CH&&idx<n-1){await dec(buf.slice(0,CH),false);buf=buf.slice(CH);}if(done)break;}
  await dec(buf,true);if(idx!==n)throw new Error("incomplete");return new Blob(parts,{type:a.t});}
function toast(t,f){const e=$("#toast");if(t===null){e.hidden=true;return;}e.hidden=false;$("#tt").textContent=t;$("#tbar").style.width=Math.round((f||0)*100)+"%";}
async function act(b){const id=b.dataset.a,m=b.dataset.m,a=DATA.assets[id];let win=m==="view"?window.open("","_blank"):null;b.disabled=true;
  try{const blob=await getBlob(id,f=>toast(a.n,f));const u=URL.createObjectURL(blob);
    if(win){win.location.href=u;}else{const l=document.createElement("a");l.href=u;l.download=a.n;document.body.appendChild(l);l.click();l.remove();setTimeout(()=>URL.revokeObjectURL(u),60000);}
    toast(null);}catch(x){if(win)win.close();toast(T("fail")+a.n,0);setTimeout(()=>toast(null),4000);}b.disabled=false;}
function show(d){DATA=d;$("#gate").hidden=true;$("#app").hidden=false;render();}
$("#gf").addEventListener("submit",async e=>{e.preventDefault();$("#err").textContent="";$("#go").disabled=true;
  try{const raw=await derive($("#pw").value);const d=await openPayload(raw);try{sessionStorage.setItem("szek",b64e(raw));}catch(_){}$("#pw").value="";show(d);}
  catch(x){$("#err").textContent=x.message==="net"?T("net"):T("bad");}$("#go").disabled=false;});
$("#mob").onclick=e=>{const on=!document.documentElement.classList.contains("mob");document.documentElement.classList.toggle("mob",on);e.currentTarget.setAttribute("aria-pressed",on);};
$("#lock").onclick=()=>{try{sessionStorage.removeItem("szek");}catch(_){}location.reload();};
(async()=>{try{const v=sessionStorage.getItem("szek");if(v)show(await openPayload(b64d(v)));}catch(_){try{sessionStorage.removeItem("szek");}catch(__){}}})();
</script></body></html>"""

if __name__ == "__main__":
    main()
