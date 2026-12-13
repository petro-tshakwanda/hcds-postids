#!/usr/bin/env python3
"""Third wave (v2.3): files from real producers, fetched AFTER the final policy was frozen.

Sources (all public, fetched over HTTPS; nothing is redistributed, only hashes are kept):
  w3_govdocs    Govdocs1 (Garfinkel et al., 2009): whole zip "threads" of a U.S. government web
                crawl; JPEG, GIF, PNG, PDF and the rare TIFF written by thousands of producers.
  w3_commons    Wikimedia Commons originals in "Taken with <camera>" categories: unedited or
                lightly edited camera photos (JPEG, some TIFF), by make and model.
  w3_archive    Internet Archive items whose ORIGINAL upload is an MP4/MOV or TIFF (user cameras,
                phones, scanners, screen recorders).

Steps (run on a machine that can reach these sites, inside the container or on the host):
  python3 experiments/05c_fetch_wave3.py plan       # writes manifests/corpora/wave3_plan.csv (URLs)
  python3 experiments/05c_fetch_wave3.py fetch      # downloads into $HCDS_DATA/raw3/<source>/ and
                                                    # writes manifests/corpora/wave3_files.lock (SHA-256)
The plan is deterministic for a given date of the source listings (it is sorted and sampled by
SHA-256 of the URL with a fixed seed); the lock records what was actually received.
"""
import argparse, csv, hashlib, io, json, os, sys, time, urllib.parse, urllib.request, zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("HCDS_DATA") or REPO / "data")
RAW3 = DATA / "raw3"
PLAN = REPO / "manifests" / "corpora" / "wave3_plan.csv"
PARTS = REPO / "manifests" / "corpora" / "wave3_plan_parts.json"
LOCK = REPO / "manifests" / "corpora" / "wave3_files.lock"
UA = "hcds-postids-research/2.3 (https://github.com/petro-tshakwanda/hcds-postids; pmushidi@unm.edu)"
SEED = "hcds-wave3-2026-12"

GOVDOCS_THREADS = [17, 101, 233, 342, 456, 512, 607, 788, 845, 931]     # ~1,000 files each
GOVDOCS_URL = "https://downloads.digitalcorpora.org/corpora/files/govdocs1/zipfiles/{:03d}.zip"
CAMERAS = ["Canon EOS 5D Mark III", "Canon EOS 80D", "Nikon D750", "Nikon D7100", "Sony ILCE-7M3",
           "Sony DSC-RX100", "Fujifilm X-T2", "Olympus E-M10", "Panasonic Lumix DMC-GX80", "Pentax K-5",
           "iPhone 12", "iPhone 8", "Samsung Galaxy S9", "Google Pixel 4a", "Huawei P20",
           "Xiaomi Redmi Note 7"]
PER_CAMERA = 40
# Category names checked against the Commons API on 2026-12-12 (all 16 exist; e.g. Apple models are
# "Taken with iPhone 12", not "Taken with Apple iPhone 12").
ARCHIVE_QUERIES = {"MP4": ('mediatype:movies AND format:"MPEG4" AND collection:opensource_movies', 250),
                   # image items (photo and scan uploads), not "texts" (books, whose file lists are megabytes)
                   "TIFF": ('mediatype:image AND format:"TIFF" AND item_size:[100000 TO 300000000]', 150)}
MAX_LOOKUPS = 6          # metadata look-ups per wanted file, at most (stops a search that finds too little)

MAX_BYTES = 60 * 2**20


def get(url, binary=True, tries=3):
    for k in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read() if binary else json.loads(r.read())
        except Exception as e:                                  # noqa: BLE001
            if k == tries - 1:
                raise
            time.sleep(2 * (k + 1))


def rank(s):
    return hashlib.sha256(f"{SEED}|{s}".encode()).hexdigest()


def _cached(name, build):
    """Plan sections are saved as they finish, so an interrupted plan resumes without new look-ups."""
    parts = json.loads(PARTS.read_text()) if PARTS.exists() else {}
    if name in parts:
        print(f"{name}: {len(parts[name])} entries (from {PARTS.name})", flush=True)
        return parts[name]
    got = build()
    parts[name] = got
    PARTS.parent.mkdir(parents=True, exist_ok=True)
    PARTS.write_text(json.dumps(parts))
    return got


def plan():
    rows = [dict(source="w3_govdocs", key=f"thread{t:03d}", url=GOVDOCS_URL.format(t), producer="", kind="zip")
            for t in GOVDOCS_THREADS]
    api = "https://commons.wikimedia.org/w/api.php"

    def commons():
        out = []
        for cam in CAMERAS:
            cat = f"Category:Taken with {cam}"
            q = dict(action="query", format="json", generator="categorymembers", gcmtitle=cat, gcmtype="file",
                     gcmlimit="500", prop="imageinfo", iiprop="url|size|mime|sha1")
            try:
                res = get(api + "?" + urllib.parse.urlencode(q), binary=False)
            except Exception as e:                              # noqa: BLE001
                print("commons:", cam, e); continue
            pages = list(res.get("query", {}).get("pages", {}).values())
            files = [(p["title"], p["imageinfo"][0]) for p in pages if p.get("imageinfo")]
            files = [(t, i) for t, i in files if i.get("mime") in ("image/jpeg", "image/tiff") and i.get("size", 0) <= MAX_BYTES]
            for t, i in sorted(files, key=lambda x: rank(x[1]["url"]))[:PER_CAMERA]:
                out.append(dict(source="w3_commons", key=t, url=i["url"], producer=cam, kind="file"))
            print("commons", cam, min(PER_CAMERA, len(files)), flush=True)
        return out

    def archive(fmt, query, n):
        out = []
        q = {"q": query, "fl[]": "identifier", "rows": str(n * MAX_LOOKUPS), "output": "json", "sort[]": "identifier asc"}
        try:
            ids = [d["identifier"] for d in get("https://archive.org/advancedsearch.php?" + urllib.parse.urlencode(q, doseq=True), binary=False)["response"]["docs"]]
        except Exception as e:                                  # noqa: BLE001
            print("archive search:", e); return out
        want = ("MPEG4", "h.264", "QuickTime") if fmt == "MP4" else ("TIFF",)
        for k, ident in enumerate(sorted(ids, key=rank), 1):
            if len(out) >= n:
                break
            if k % 50 == 0:
                print(f"archive {fmt}: {k} items looked up, {len(out)} files kept", flush=True)
            try:
                meta = get(f"https://archive.org/metadata/{ident}", binary=False, tries=2)
            except Exception:                                   # noqa: BLE001
                continue
            fs = [f for f in meta.get("files", []) if f.get("source") == "original" and f.get("format") in want
                  and 0 < int(f.get("size", 0) or 0) <= MAX_BYTES]
            if not fs:
                continue
            f = sorted(fs, key=lambda f: rank(f["name"]))[0]
            url = f"https://archive.org/download/{ident}/{urllib.parse.quote(f['name'])}"
            out.append(dict(source="w3_archive", key=f"{ident}/{f['name']}", url=url, producer=fmt, kind="file"))
        print("archive", fmt, len(out), flush=True)
        return out

    rows += _cached("commons", commons)
    for fmt, (query, n) in ARCHIVE_QUERIES.items():
        rows += _cached(f"archive_{fmt}", lambda: archive(fmt, query, n))
    PLAN.parent.mkdir(parents=True, exist_ok=True)
    with open(PLAN, "w", newline="") as fh:
        w = csv.DictWriter(fh, ["source", "key", "url", "producer", "kind"]); w.writeheader(); w.writerows(rows)
    print(f"plan: {len(rows)} entries -> {PLAN}")


def download(url, dst):
    """Stream url to dst (via dst.part); resumable at file level: an existing dst is kept."""
    if dst.exists():
        return
    tmp = dst.with_name(dst.name + ".part")
    for k in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=300) as r, open(tmp, "wb") as fh:
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    fh.write(chunk)
            tmp.rename(dst)
            return
        except Exception:                                       # noqa: BLE001
            if k == 3:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(5 * (k + 1))


def _entry(src, producer, url, p):
    b = p.read_bytes()
    return dict(source=src, producer=producer, url=url, relpath=str(p.relative_to(RAW3)), size=len(b),
                sha256=hashlib.sha256(b).hexdigest())


def fetch():
    """Download every planned item. Safe to re-run after an interruption: finished items are skipped,
    and the lock is rebuilt from what is on disk."""
    rows = list(csv.DictReader(open(PLAN)))
    lock, failed = [], 0
    for i, r in enumerate(rows, 1):
        dst_dir = RAW3 / r["source"] / (r["producer"].replace(" ", "_") or "all")
        dst_dir.mkdir(parents=True, exist_ok=True)
        try:
            if r["kind"] == "zip":
                out = dst_dir / r["key"]
                done = out / ".done"
                if not done.exists():
                    zpath = RAW3 / "_zips" / f"{r['key']}.zip"
                    zpath.parent.mkdir(parents=True, exist_ok=True)
                    download(r["url"], zpath)
                    with zipfile.ZipFile(zpath) as z:
                        for n in z.namelist():
                            if n.endswith("/"):
                                continue
                            p = out / Path(n).name
                            p.parent.mkdir(parents=True, exist_ok=True)
                            p.write_bytes(z.read(n))
                    done.write_text(r["url"] + "\n")
                    zpath.unlink()                              # keep only the extracted files
                for p in sorted(out.iterdir()):
                    if p.is_file() and p.name != ".done":
                        lock.append(_entry(r["source"], r["producer"], r["url"] + "#" + p.name, p))
            else:
                name = hashlib.sha256(r["url"].encode()).hexdigest()[:16] + "_" + \
                       Path(urllib.parse.urlparse(r["url"]).path).name[-60:]
                p = dst_dir / urllib.parse.unquote(name).replace("/", "_")
                download(r["url"], p)
                if p.stat().st_size > MAX_BYTES:                # listing was stale: do not keep it
                    p.unlink(); continue
                lock.append(_entry(r["source"], r["producer"], r["url"], p))
                time.sleep(0.2)
        except Exception as e:                                  # noqa: BLE001
            failed += 1
            print("FAILED", r["url"], e, flush=True); continue
        print(f"[{i}/{len(rows)}]", r["source"], r["key"][:70], flush=True)
    with open(LOCK, "w", newline="") as fh:
        w = csv.DictWriter(fh, ["source", "producer", "url", "relpath", "size", "sha256"]); w.writeheader(); w.writerows(lock)
    print(f"{len(lock)} files -> {RAW3}; lock {LOCK}; {failed} items failed "
          f"({'re-run fetch to retry them' if failed else 'none'})")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("step", choices=["plan", "fetch"]); a = ap.parse_args()
    {"plan": plan, "fetch": fetch}[a.step]()
