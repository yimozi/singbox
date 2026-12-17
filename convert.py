#!/usr/bin/env python3
"""Clash classical YAML -> sing-box .srs (binary rule-set).

仅用 Python 标准库；编译环节调用官方 sing-box 的 `rule-set compile`。
用法: python3 convert.py --sing-box ./bin/sing-box --out dist
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

# Clash classical 规则类型 -> sing-box source rule 字段
FIELD = {
    "DOMAIN-SUFFIX": "domain_suffix",
    "DOMAIN": "domain",
    "DOMAIN-KEYWORD": "domain_keyword",
    "DOMAIN-REGEX": "domain_regex",
    "IP-CIDR": "ip_cidr",
    "IP-CIDR6": "ip_cidr",
    "SRC-IP-CIDR": "source_ip_cidr",
    "PROCESS-NAME": "process_name",
    "PROCESS-PATH": "process_path",
}
UA = {"User-Agent": "srs-auto-build/1.0 (+github-actions)"}


def fetch(url, tries=3):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read().decode("utf-8", "ignore")
        except Exception as e:  # noqa: BLE001
            last = e
    raise RuntimeError(f"download failed: {url}: {last}")


def payload_lines(text):
    """取出 YAML `payload:` 段里的 `- ` 条目，容忍引号、CR、注释。"""
    in_payload = False
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.lower().startswith("payload:"):
            in_payload = True
            continue
        if not in_payload:
            continue
        if s.startswith("- "):
            v = s[2:].strip().strip("\"'").strip()
            if v and not v.startswith("#"):
                out.append(v)
        elif s and not s.startswith("#"):
            break
    return out


def to_source(lines):
    """按类型分组；每组一个 dict 且只含单字段数组（多字段是 AND 语义，不能用）。"""
    grouped = {}
    ignored = {}
    for raw in lines:
        parts = [x.strip() for x in raw.split(",")]
        kind = parts[0].upper()
        field = FIELD.get(kind)
        if not field or len(parts) < 2 or not parts[1]:
            ignored[kind] = ignored.get(kind, 0) + 1
            continue
        val = parts[1]
        # 域名类统一小写（sing-box 编译期本就会归一化）；IP/CIDR 保持原样
        if field.startswith("domain"):
            val = val.lower()
        grouped.setdefault(field, [])
        if val not in grouped[field]:
            grouped[field].append(val)
    rules = [{k: v} for k, v in grouped.items() if v]
    return {"version": 3, "rules": rules}, sum(len(v) for v in grouped.values()), ignored


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120)


def build_one(item, args, tmpdir):
    tag, url = item["tag"], item["url"]
    dst_srs = os.path.join(args.out, tag + ".srs")
    dst_json = os.path.join(args.out, tag + ".json")
    rec = {"tag": tag, "name": item.get("name", tag), "url": url}
    try:
        lines = payload_lines(fetch(url))
        if not lines:
            raise RuntimeError("empty payload")
        doc, count, ignored = to_source(lines)
        if count == 0:
            raise RuntimeError("no supported rules")

        src = os.path.join(tmpdir, tag + ".json")
        tmp_srs = os.path.join(tmpdir, tag + ".srs")
        with open(src, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, separators=(",", ":"))

        r = run([args.sing_box, "rule-set", "compile", src, "-o", tmp_srs])
        if r.returncode != 0 or not os.path.isfile(tmp_srs) or os.path.getsize(tmp_srs) == 0:
            raise RuntimeError("compile failed: " + (r.stderr or r.stdout).strip()[:200])

        compiled = 0
        if args.verify:
            dec = os.path.join(tmpdir, tag + ".dec.json")
            r2 = run([args.sing_box, "rule-set", "decompile", tmp_srs, "-o", dec])
            if r2.returncode == 0:
                try:
                    d = json.load(open(dec, encoding="utf-8"))
                    for rule in d.get("rules", []):
                        for v in rule.values():
                            compiled += len(v) if isinstance(v, list) else 1
                except Exception:  # noqa: BLE001
                    compiled = 0

        # 编译成功后才覆盖已有产物；失败时旧文件保持不变
        shutil.copyfile(tmp_srs, dst_srs)
        with open(dst_json, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=2)
        rec.update({
            "status": "ok",
            "source_rules": count,
            "compiled_rules": compiled or None,
            "srs_bytes": os.path.getsize(dst_srs),
            "srs_sha256": sha256(dst_srs),
            "ignored": ignored,
        })
    except Exception as e:  # noqa: BLE001
        rec.update({"status": "failed", "error": str(e), "kept_previous": os.path.isfile(dst_srs)})
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--providers", default="providers.json")
    ap.add_argument("--out", default="dist")
    ap.add_argument("--sing-box", default=os.environ.get("SINGBOX_BIN", "sing-box"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--verify", action="store_true", help="decompile 反校验条数")
    args = ap.parse_args()

    providers = json.load(open(args.providers, encoding="utf-8"))
    os.makedirs(args.out, exist_ok=True)
    r = run([args.sing_box, "version"])
    if r.returncode != 0:
        print("sing-box 不可用:", r.stderr.strip()[:300], file=sys.stderr)
        return 2
    core_ver = (r.stdout or r.stderr).strip().splitlines()[0]

    with tempfile.TemporaryDirectory() as tmpdir, \
         concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        results = list(ex.map(lambda x: build_one(x, args, tmpdir), providers))

    ok = [r for r in results if r["status"] == "ok"]
    failed = [r for r in results if r["status"] != "ok"]

    manifest = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "core": core_ver,
        "total": len(results),
        "ok": len(ok),
        "failed": len(failed),
        "source_rules": sum(r["source_rules"] for r in ok),
        "compiled_rules": sum(r["compiled_rules"] or r["source_rules"] for r in ok),
        "items": results,
    }
    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    sums = []
    for fn in sorted(os.listdir(args.out)):
        if fn.endswith((".srs", ".json")):
            sums.append(f"{sha256(os.path.join(args.out, fn))}  {fn}\n")
    with open(os.path.join(args.out, "SHA256SUMS.txt"), "w", encoding="utf-8") as f:
        f.writelines(sums)

    print(f"core: {core_ver}")
    print(f"ok={len(ok)} failed={len(failed)} source_rules={manifest['source_rules']}")
    for r in failed:
        print("  FAIL", r["tag"], r["error"], "(kept previous)" if r["kept_previous"] else "")
    if len(ok) < len(results) * 0.8:
        print("成功数不足 80%，拒绝发布", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
