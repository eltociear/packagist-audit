#!/usr/bin/env python3
"""Reproduce the FINDINGS.md corpus run.

  python3 scripts/bulk_scan.py enumerate 5000 top.json          # Packagist popular list + all composer-plugin names
  python3 scripts/bulk_scan.py split top.json 1200 800 calib.json holdout.json
        # calibration = popular ranks 1..1200 + every composer-plugin in the top 5000;
        # held-out   = the next 800 non-plugin packages by popularity (disjoint)
  python3 scripts/bulk_scan.py fetch holdout.json --cache DIR   # download only, no scan
  python3 scripts/bulk_scan.py run calib.json calib-out.json --cache DIR [--workers 4]

`run` downloads each package's latest stable dist zip into DIR (never extracted, never
installed) and scans each one in its own subprocess with a timeout, so one pathological file
cannot hang the run. Per package it records the calibrated result and a context-blind
("naive") pass: every CRITICAL/HIGH/MEDIUM regex over every PHP file, comments, strings and
tests included.
"""
import concurrent.futures as cf
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

ROOT = os.environ.get("PACKAGIST_AUDIT_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import packagist_audit as pa  # noqa: E402

UA = {"User-Agent": "packagist-audit-research/%s (+https://github.com/eltociear/packagist-audit)" % pa.__version__}


def _json(url):
    return json.loads(pa._get(url))


def enumerate_top(n, out):
    rows, page = [], 1
    while len(rows) < n:
        d = _json("https://packagist.org/explore/popular.json?per_page=100&page=%d" % page)
        rows += [{"name": p["name"], "downloads": p["downloads"]} for p in d["packages"]]
        page += 1
        time.sleep(0.5)
    plugins = _json("https://packagist.org/packages/list.json?type=composer-plugin")["packageNames"]
    json.dump({"popular": rows[:n], "plugins": plugins, "date": time.strftime("%Y-%m-%d")}, open(out, "w"))


def split(top, ncal, nhold, out_cal, out_hold):
    d = json.load(open(top))
    names = [p["name"] for p in d["popular"]]
    plugins = set(d["plugins"])
    cal = [{"rank": i + 1, "name": n, "plugin": n in plugins} for i, n in enumerate(names[:ncal])]
    cal += [{"rank": i + 1, "name": n, "plugin": True} for i, n in enumerate(names) if i >= ncal and n in plugins]
    hold = []
    for i, n in enumerate(names[ncal:], ncal):
        if n in plugins:
            continue
        hold.append({"rank": i + 1, "name": n, "plugin": False})
        if len(hold) == nhold:
            break
    json.dump(cal, open(out_cal, "w"), indent=0)
    json.dump(hold, open(out_hold, "w"), indent=0)
    print("calibration", len(cal), "held-out", len(hold))


def _safe(name):
    return name.replace("/", "__")


def fetch(row, cache):
    base = os.path.join(cache, _safe(row["name"]))
    if os.path.exists(base + ".meta.json") and (os.path.exists(base + ".zip") or
                                                json.load(open(base + ".meta.json")).get("error")):
        return
    meta = {"name": row["name"]}
    try:
        versions, chosen = pa.fetch_metadata(row["name"])
        meta.update(version=chosen.get("version"), type=chosen.get("type"),
                    versions=[{k: v.get(k) for k in ("version", "time", "source", "dist", "abandoned")}
                              for v in versions[:40]])
        url = pa.dist_url(chosen.get("dist"))
        if not url:
            raise LookupError("no dist")
        data = pa._get(url, timeout=60, limit=pa.MAX_ZIP)
        with open(base + ".zip.part", "wb") as fh:
            fh.write(data)
        os.rename(base + ".zip.part", base + ".zip")
    except Exception as e:
        meta["error"] = str(e)[:160]
    json.dump(meta, open(base + ".meta.json", "w"))


NAIVE = [(pg["id"], re.compile(rx, re.I)) for sev in ("critical", "high", "medium")
         for pg in pa.PATTERNS[sev] for rx in pg["regexes"]]
# What a context-free "PHP malware grep" flags: dangerous functions anywhere in the package.
GREP = [("eval", re.compile(r"(?<![\w>:$])eval\s*\(", re.I)),
        ("exec_family", re.compile(r"(?<![\w>:$])(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\(", re.I)),
        ("base64_decode", re.compile(r"(?<![\w>:$])base64_decode\s*\(", re.I)),
        ("gzinflate_rot13", re.compile(r"(?<![\w>:$])(?:gzinflate|gzuncompress|str_rot13)\s*\(", re.I)),
        ("create_function", re.compile(r"(?<![\w>:$])create_function\s*\(", re.I)),
        ("assert_call", re.compile(r"(?<![\w>:$])assert\s*\(\s*\$", re.I)),
        ("superglobal_env", re.compile(r"\$_ENV\b|getenv\s*\(\s*\)", re.I))]


def one(zip_path):
    """Scan one cached dist zip; print a JSON line. Runs in a subprocess."""
    files = pa.files_from_zip(open(zip_path, "rb").read())
    r = pa.scan_package(files)
    naive = set()
    for p, t in files.items():
        if p.endswith(pa.SCAN_EXT):
            for pid, rx in NAIVE:
                if pid not in naive and rx.search(t):
                    naive.add(pid)
    grep = set()
    for p, t in files.items():
        if p.endswith(pa.SCAN_EXT):
            for gid, rx in GREP:
                if gid not in grep and rx.search(t):
                    grep.add(gid)
    caps = {}
    for f in r["info"] + r["findings"]:
        caps.setdefault(f["ctx"], set()).add(f["id"])
    print(json.dumps({"level": r["risk_level"], "exec_context": r["exec_context"],
                      "findings": [(f["severity"], f["id"], f["file"], f["line"], f["context"][:160], f["ctx"])
                                   for f in r["findings"]],
                      "caps": {k: sorted(v) for k, v in caps.items()},
                      "naive": sorted(naive), "grep": sorted(grep), "nfiles": len(files)}))


def run(listf, out, cache, workers=4):
    os.makedirs(cache, exist_ok=True)
    rows = json.load(open(listf))
    with cf.ThreadPoolExecutor(workers) as ex:
        list(ex.map(lambda r: fetch(r, cache), rows))

    def scan_row(row):
        base = os.path.join(cache, _safe(row["name"]))
        meta = json.load(open(base + ".meta.json"))
        res = dict(row, version=meta.get("version"), type=meta.get("type"))
        if meta.get("error"):
            res["error"] = meta["error"]
            return res
        try:
            p = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "one", base + ".zip"],
                               capture_output=True, text=True, timeout=1800)
            res.update(json.loads(p.stdout.strip().splitlines()[-1]))
        except subprocess.TimeoutExpired:
            res["error"] = "scan timeout"
        except Exception as e:
            res["error"] = "scan failed: %s" % str(e)[:100]
        if "versions" not in meta:   # cached before versions were stored
            try:
                vs, _ = pa.fetch_metadata(row["name"])
                meta["versions"] = [{k: v.get(k) for k in ("version", "time", "source", "dist", "abandoned")}
                                    for v in vs[:40]]
                json.dump(meta, open(base + ".meta.json", "w"))
            except Exception:
                meta["versions"] = []
        vs = meta["versions"]
        chosen = next((v for v in vs if v.get("version") == meta.get("version")), None)
        mf = [m for m in pa.metadata_checks(vs, chosen) if m["severity"] != "INFO"] if chosen else []
        if mf:
            res["metadata"] = [(m["severity"], m["id"], m["context"]) for m in mf]
        return res
    with cf.ThreadPoolExecutor(workers) as ex:
        results = list(ex.map(scan_row, rows))
    json.dump(results, open(out, "w"), indent=0)
    c = {}
    for r in results:
        k = r.get("level", "ERROR") if not r.get("error") else "ERROR"
        c[k] = c.get(k, 0) + 1
    print(listf, len(results), c)


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "enumerate":
        enumerate_top(int(a[1]), a[2])
    elif a[0] == "split":
        split(a[1], int(a[2]), int(a[3]), a[4], a[5])
    elif a[0] == "fetch":  # download only (lets the held-out set be cached before rules are frozen)
        os.makedirs(a[a.index("--cache") + 1], exist_ok=True)
        with cf.ThreadPoolExecutor(4) as ex:
            list(ex.map(lambda r: fetch(r, a[a.index("--cache") + 1]), json.load(open(a[1]))))
    elif a[0] == "one":
        one(a[1])
    elif a[0] == "run":
        w = int(a[a.index("--workers") + 1]) if "--workers" in a else 4
        run(a[1], a[2], a[a.index("--cache") + 1], w)
