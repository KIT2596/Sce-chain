#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Ehole 扫描结果上报脚本
======================
读取 Ehole 指纹扫描的输出 fig.json（含 url/cms/server/statuscode/length/title），
筛选"存活"资产后，通过平台 URL 上报接口批量上报。

平台接口：
    POST /api/login         登录（session cookie）
    POST /api/urls/report/batch   批量上报 URL（可单条/批量）
说明：上报仅接受 http/https，且只上报存活资产（默认 200<=code<400，可配置）。

用法示例：
    python3 report_alive.py fig.json
    python3 report_alive.py --input fig.json --base http://192.168.148.178:8061
    python3 report_alive.py fig.json --all                 # 上报全部（不过滤）
    python3 report_alive.py fig.json --min-status 200      # 只要 >=200 的
    python3 report_alive.py fig.json --exclude-codes 502,511,410
    # 也可用 X-Scan-Token 认证（不登录）：
    SCAN_TOKEN=xxxx python3 report_alive.py fig.json --scan-token
"""
import argparse
import json
import os
import sys
import time
from urllib.parse import urlparse

try:
    import urllib.request
    import urllib.error
    import http.cookiejar
except ImportError:  # pragma: no cover
    sys.exit("需要 Python 3 标准库 urllib")

DEFAULT_STATUS_OK = set(range(200, 400))  # 默认存活判定：2xx/3xx


def make_opener(token=None):
    """构造 opener：有 token 用 X-Scan-Token，否则用登录后的 session cookie。"""
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    if token:
        opener.addheaders = [("X-Scan-Token", token)]
    return opener


def login(base, username, password, opener):
    """登录并返回 session id/错误信息。"""
    body = json.dumps({"username": username, "password": password}).encode()
    req = urllib.request.Request(base + "/api/login", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8"))
        if data.get("code") == 0:
            print(f"[*] 登录成功: {username}")
            return data
        print(f"[!] 登录失败: {data.get('msg')}")
    except urllib.error.HTTPError as e:
        print(f"[!] 登录请求失败 HTTP {e.code}: {e.read().decode('utf-8')[:200]}")
    except Exception as e:
        print(f"[!] 登录异常: {e}")
    return None


def post_batch(base, opener, items, chunk=100, retries=3):
    """批量上报，分片、失败重试；返回 (created, updated, failed, errors)。"""
    created = updated = failed = 0
    errors = []
    for i in range(0, len(items), chunk):
        part = items[i:i + chunk]
        body = json.dumps({"items": part}).encode()
        ok = False
        for attempt in range(1, retries + 1):
            req = urllib.request.Request(base + "/api/urls/report/batch", data=body,
                                         headers={"Content-Type": "application/json"}, method="POST")
            try:
                with opener.open(req, timeout=60) as r:
                    resp = json.loads(r.read().decode("utf-8"))
                ok = True
                break
            except urllib.error.HTTPError as e:
                print(f"[!] 分片 {i // chunk + 1} 请求失败 HTTP {e.code}（第 {attempt} 次）: "
                      f"{e.read().decode('utf-8')[:200]}")
                time.sleep(2 * attempt)
            except Exception as e:
                print(f"[!] 分片 {i // chunk + 1} 异常（第 {attempt} 次）: {e}")
                time.sleep(2 * attempt)
        if not ok:
            failed += len(part)
            for j in range(len(part)):
                errors.append({"index": i + j, "reason": "分片请求失败"})
            continue
        data = resp.get("data") or {}
        created += data.get("created", 0)
        updated += data.get("updated", 0)
        failed += data.get("failed", 0)
        for e in data.get("errors", []):
            errors.append({"index": i + e.get("index", 0), "reason": e.get("reason")})
        print(f"[*] 分片 {i // chunk + 1}: 上报 {len(part)} 条 "
              f"(created={data.get('created', 0)}, updated={data.get('updated', 0)}, "
              f"failed={data.get('failed', 0)})")
    return created, updated, failed, errors


def load_records(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        sys.exit(f"[!] {path} 应为 JSON 数组（Ehole 扫描结果），实际为 {type(data).__name__}")
    return data


def parse_status(val):
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    return val


def pick_alive(records, mode, min_status, exclude_codes):
    """从 Ehole 结果中筛选要上报的记录。"""
    chosen, dropped = [], []
    for idx, rec in enumerate(records):
        url = (rec.get("url") or "").strip()
        scheme = urlparse(url).scheme.lower()
        code = parse_status(rec.get("statuscode"))
        if scheme not in ("http", "https"):
            dropped.append((idx, f"非 http/https: {url}"))
            continue
        if mode == "all":
            chosen.append(rec)
            continue
        if code is None:
            dropped.append((idx, f"缺少 statuscode: {url}"))
            continue
        if code in exclude_codes:
            dropped.append((idx, f"状态码 {code} 被排除: {url}"))
            continue
        if mode == "min" and code < min_status:
            dropped.append((idx, f"状态码 {code} < {min_status}: {url}"))
            continue
        if mode == "ok" and code not in DEFAULT_STATUS_OK:
            dropped.append((idx, f"状态码 {code} 非 2xx/3xx: {url}"))
            continue
        chosen.append(rec)
    return chosen, dropped


def build_payload(records, default_stat="none", with_cms=False):
    """把 Ehole 字段映射为平台 UrlInput 字段（code/length/server/title/stat/remark）。"""
    items = []
    seen = set()
    for rec in records:
        url = (rec.get("url") or "").strip()
        if url in seen:          # 按规范化 URL 去重（平台以该 URL 为唯一键）
            continue
        seen.add(url)
        item = {"url": url}
        code = parse_status(rec.get("statuscode"))
        if code is not None:
            item["code"] = code
        if rec.get("length") is not None:
            item["length"] = int(rec.get("length") or 0)
        server = rec.get("server")
        if server in (None, "", "None"):
            server = None
        if server:
            item["server"] = str(server)[:255]
        title = rec.get("title")
        if title in (None, ""):
            title = None
        if title:
            item["title"] = str(title)[:500]
        item["stat"] = default_stat if default_stat in ("api", "html", "static", "none") else "none"
        remark_parts = []
        if with_cms and rec.get("cms"):
            remark_parts.append(f"cms={rec['cms']}")
        if remark_parts:
            item["remark"] = "; ".join(remark_parts)
        items.append(item)
    return items


def main():
    ap = argparse.ArgumentParser(description="上报 Ehole 扫描结果中的存活 IP 资产")
    ap.add_argument("input", nargs="?", default="fig.json", help="Ehole 扫描结果 JSON（默认 fig.json）")
    ap.add_argument("--base", default=os.environ.get("REPORT_BASE", "http://192.168.148.178:8061"),
                    help="平台地址（默认 http://192.168.148.178:8061）")
    ap.add_argument("--username", default="admin", help="登录用户名（默认 admin）")
    ap.add_argument("--password", default=os.environ.get("REPORT_PASSWORD", "admin123"),
                    help="登录密码（默认 admin123）")
    ap.add_argument("--scan-token", action="store_true",
                    help="改用 X-Scan-Token 认证（此时不登录，token 取自环境变量 SCAN_TOKEN）")
    ap.add_argument("--mode", choices=["ok", "min", "all"], default="ok",
                    help="筛选方式：ok=默认存活(2xx/3xx)；min=>=min-status；all=全部")
    ap.add_argument("--min-status", type=int, default=200, help="mode=min 时使用的最小状态码")
    ap.add_argument("--exclude-codes", default="", help="额外排除的状态码，逗号分隔，如 502,511")
    ap.add_argument("--stat", default="none", choices=["api", "html", "static", "none"],
                    help="URL 类型（平台 stat 字段），默认 none")
    ap.add_argument("--with-cms", action="store_true", help="把 cms 指纹写入 remark")
    ap.add_argument("--chunk", type=int, default=100, help="每批上报条数（默认 100）")
    args = ap.parse_args()

    base = args.base.rstrip("/")
    records = load_records(args.input)
    print(f"[*] 输入 {args.input}: 共 {len(records)} 条")

    exclude_codes = {int(c) for c in args.exclude_codes.split(",") if c.strip().isdigit()}
    chosen, dropped = pick_alive(records, args.mode, args.min_status, exclude_codes)
    if dropped:
        from collections import Counter
        reasons = Counter(r for _, r in dropped)
        print(f"[*] 已过滤掉 {len(dropped)} 条（非存活/被排除），原因摘要：")
        for reason, n in reasons.most_common(10):
            print(f"    - {reason}（{n}）")
        if len(reasons) > 10:
            print(f"    ... 其余 {len(reasons) - 10} 种原因略")
    if not chosen:
        sys.exit("[!] 没有符合条件的存活资产，退出。")

    items = build_payload(chosen, default_stat=args.stat, with_cms=args.with_cms)
    print(f"[*] 待上报存活资产（去重后）: {len(items)} 条")

    # 认证
    token = os.environ.get("SCAN_TOKEN") if args.scan_token else None
    opener = make_opener(token)
    if token:
        print("[*] 使用 X-Scan-Token 认证")
    else:
        if not login(base, args.username, args.password, opener):
            sys.exit("[!] 登录失败，终止。")

    created, updated, failed, errors = post_batch(base, opener, items, chunk=args.chunk)
    print("\n==== 上报完成 ====")
    print(f"新建:{created}  更新:{updated}  失败:{failed}")
    if errors:
        print(f"错误明细（前 20 条）:")
        for e in errors[:20]:
            print(f"  index={e.get('index')} reason={e.get('reason')}")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
