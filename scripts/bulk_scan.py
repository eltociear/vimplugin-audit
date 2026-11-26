#!/usr/bin/env python3
"""Reproduce the corpus run.

  1. build the ranked list (GitHub topic searches neovim-plugin / vim-plugin / nvim-plugin /
     neovim-lua-plugin / vim-plugins / neovim-plugins / nvim, star-sliced; language:"Vim Script";
     every github.com link in rockerBOO/awesome-neovim's README), forks dropped, sorted by stars:
       python3 scripts/bulk_scan.py list  ranked.json
  2. fetch + scan a slice (each repo's codeload tarball is read in memory; nothing is extracted or
     executed; each scan runs in its own subprocess with a timeout, 4 workers):
       python3 scripts/bulk_scan.py scan  ranked.json 0 1300 calib.json
  3. summarise:
       python3 scripts/bulk_scan.py report calib.json

Only repos with a runtimepath layout (plugin/ autoload/ lua/ ftplugin/ ftdetect/ after/ syntax/
colors/ indent/ denops/ rplugin/ compiler/ python3/ pythonx/) and no root init.lua / init.vim /
vimrc (a personal config, not a plugin) count as plugins. Calibration = the first 1,300 plugins by
stars, held-out = the next plugins after that, scanned once with the rules frozen.
Requires an authenticated `gh` CLI for step 1.
"""
import base64
import concurrent.futures as cf
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import vimplugin_audit as va  # noqa: E402

RT = re.compile(r"^(?:after/)?(?:plugin|autoload|lua|ftplugin|ftdetect|syntax|colors|indent|denops|rplugin|compiler|python3|pythonx)/")
TOPICS = ("neovim-plugin", "vim-plugin", "nvim-plugin", "neovim-lua-plugin", "vim-plugins", "neovim-plugins", "nvim")
SLICES = ("stars:>=2000", "stars:800..1999", "stars:400..799", "stars:250..399", "stars:150..249",
          "stars:100..149", "stars:70..99", "stars:50..69")


def gh(args):
    for i in range(6):
        r = subprocess.run(["gh", "api"] + args, capture_output=True, text=True)
        if r.returncode == 0:
            return json.loads(r.stdout)
        time.sleep(10 * (i + 1))
    return {}


def build_list(out):
    repos = {}

    def add(it):
        repos.setdefault(it["full_name"], {"repo": it["full_name"], "stars": it["stargazers_count"],
                                           "fork": it.get("fork"), "size": it.get("size")})
    queries = ["topic:%s %s fork:false" % (t, s) for t in TOPICS for s in SLICES]
    queries += ['language:"Vim Script" %s fork:false' % s for s in
                ("stars:>=3000", "stars:1500..2999", "stars:900..1499", "stars:600..899", "stars:400..599",
                 "stars:300..399", "stars:220..299", "stars:160..219", "stars:120..159")]
    for q in queries:
        for page in range(1, 11):
            d = gh(["-X", "GET", "search/repositories", "-f", "q=" + q, "-f", "sort=stars", "-f", "per_page=100",
                    "-f", "page=%d" % page])
            items = d.get("items", [])
            for it in items:
                add(it)
            time.sleep(2.2)
            if len(items) < 100:
                break
    d = gh(["repos/rockerBOO/awesome-neovim/readme"])
    txt = base64.b64decode(d.get("content", "")).decode("utf-8", "replace")
    aw = sorted(set(m.group(1).rstrip(".") for m in re.finditer(r"\(https://github\.com/([\w.-]+/[\w.-]+)\)", txt)))
    missing = [a for a in aw if a not in repos]
    for i in range(0, len(missing), 80):
        chunk = missing[i:i + 80]
        q = "query{" + " ".join("r%d: repository(owner:%s, name:%s){nameWithOwner stargazerCount isFork diskUsage}"
                                % (j, json.dumps(a.split("/")[0]), json.dumps(a.split("/")[1]))
                                for j, a in enumerate(chunk)) + "}"
        data = (gh(["graphql", "-f", "query=" + q]) or {}).get("data") or {}
        for v in data.values():
            if v:
                repos.setdefault(v["nameWithOwner"], {"repo": v["nameWithOwner"], "stars": v["stargazerCount"],
                                                      "fork": v["isFork"], "size": v["diskUsage"]})
    ranked = sorted((v for v in repos.values() if not v.get("fork")), key=lambda v: -v["stars"])
    json.dump(ranked, open(out, "w"))
    print("%d repos -> %s" % (len(ranked), out))


def _one(repo):
    """Child process: fetch + scan one repo, print JSON."""
    files = va.fetch_repo(repo)
    is_plugin = any(RT.match(p) for p in files) and not any(p in ("init.lua", "init.vim", "vimrc", ".vimrc") for p in files)
    r = va.scan_target(files, repo)
    print(json.dumps({"repo": repo, "plugin": is_plugin, "level": r["risk_level"], "hooks": r.get("build_hooks"),
                      "findings": [(f["severity"], f["id"], f["file"], f["line"], f.get("exec_context"))
                                   for f in r["findings"]]}))


def scan(ranked, lo, hi, out):
    items = json.load(open(ranked))[int(lo):int(hi)]

    def work(it):
        try:
            p = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "_one", it["repo"]],
                               capture_output=True, text=True, timeout=420)
            return json.loads(p.stdout) if p.stdout.strip() else {"repo": it["repo"], "level": "ERROR"}
        except subprocess.TimeoutExpired:
            return {"repo": it["repo"], "level": "TIMEOUT"}
    with cf.ThreadPoolExecutor(4) as ex:
        res = list(ex.map(work, items))
    json.dump(res, open(out, "w"), indent=0)
    report(out)


def report(path):
    res = [r for r in json.load(open(path)) if r.get("plugin")]
    c = Counter(r["level"] for r in res)
    print("%d plugins: %s" % (len(res), dict(c)))
    for r in res:
        if va.SEV_ORDER.get(r["level"], 0) >= 3:
            print("  %s %s %s" % (r["level"], r["repo"], sorted({f[1] for f in r["findings"] if va.SEV_ORDER[f[0]] >= 3})))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "_one":
        _one(a[1])
    elif a and a[0] == "list":
        build_list(a[1])
    elif a and a[0] == "scan":
        scan(*a[1:5])
    elif a and a[0] == "report":
        report(a[1])
    else:
        print(__doc__)
