#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
将 naabu 扫描结果（JSON Lines）上报到 ARL 灯塔的端口报告接口。

- 数据源: naabu -json 格式, 每行为一个开放端口 {"host","ip","port","protocol","timestamp","tls"}
- 上报接口: POST /api/ports/report/batch (ip + port upsert)
- 存活资产: naabu 默认仅输出探测存活的开放端口, 统一按 status="open" 上报

认证方式(二选一, 环境变量优先):
  USERNAME / PASSWORD  -> 调用 /api/login 获取 session cookie
  SCAN_TOKEN           -> X-Scan-Token 请求头(服务端配置了 SCAN_TOKEN 时使用)

用法:
  python3 report_naabu.py naabu.json
  USERNAME=admin PASSWORD=admin123 python3 report_naabu.py naabu.json
  SCAN_TOKEN=xxx python3 report_naabu.py naabu.json
"""
import argparse
import json
import os
import sys
import time
from collections import OrderedDict

import requests

BASE_URL = os.environ.get("ARL_BASE_URL", "http://192.168.148.178:8061")

# 常见端口 -> 服务名(仅作参考填充 service 字段, 不影响唯一键, 可自行增删)
COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 514: "syslog",
    587: "submission", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
    1080: "socks-proxy", 1433: "mssql", 1521: "oracle", 2049: "nfs",
    2181: "zookeeper", 2375: "docker", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5672: "amqp", 5900: "vnc", 6379: "redis",
    7001: "weblogic", 8000: "http-alt", 8009: "ajp", 8080: "http-alt",
    8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "php-fpm",
    9092: "kafka", 9200: "elasticsearch", 10000: "webmin", 11211: "memcached",
    27017: "mongodb", 50000: "sap", 50070: "hdfs-namenode",
}


class ARLReportError(Exception):
    pass


def fmt_time(ns_timestamp: str) -> str:
    """naabu 时间戳(RFC3339Nano) -> 平台格式 YYYY-MM-DD HH:MM:SS"""
    try:
        if not ns_timestamp:
            return time.strftime("%Y-%m-%d %H:%M:%S")
        # 统一补足微秒解析
        ts = ns_timestamp
        if "." in ts:
            head, _, frac = ts.rpartition(".")
            # 去除时区后缀再补 6 位微秒
            frac = "".join(ch for ch in frac if ch.isdigit())
            ts = head + "." + (frac + "000000")[:6] + "Z"
        from datetime import datetime, timezone

        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return time.strftime("%Y-%m-%d %H:%M:%S")


def load_naabu(path: str):
    """读取 naabu json-lines / 数组, 按 (ip, port, protocol) 去重, 返回 PortInput 列表"""
    items = OrderedDict()
    with open(path, "r", encoding="utf-8") as f:
        data = f.read().strip()
    if not data:
        raise SystemExit(f"[!] {path} 为空")
    try:
        raw = json.loads(data)
        if isinstance(raw, list):
            records = raw
        else:
            records = [raw]
    except json.JSONDecodeError:
        # JSON Lines
        records = []
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, list):
                    records.extend(obj)
                else:
                    records.append(obj)

    for r in records:
        if not isinstance(r, dict):
            continue
        ip = str(r.get("ip", "")).strip()
        port = r.get("port")
        if not ip or not port:
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if not (1 <= port <= 65535):
            continue
        key = (ip, port, r.get("protocol", "tcp"))
        items.setdefault(key, r)
    return list(items.values())


def build_payload(records, default_status="open"):
    """构造 PortInput 列表"""
    payloads = []
    for r in records:
        item = {
            "ip": str(r["ip"]).strip(),
            "port": int(r["port"]),
            "protocol": r.get("protocol", "tcp") or "tcp",
            "status": default_status,          # naabu 输出即存活端口
            "last_scan_at": fmt_time(r.get("timestamp", "")),
        }
        host = (r.get("host") or "").strip()
        if host:
            item["domain"] = host               # 仅展示/检索, 不参与唯一键
        svc = COMMON_SERVICES.get(item["port"])
        if svc:
            item["service"] = svc
        payloads.append(item)
    return payloads


def get_auth_headers(session, args):
    """SCAN_TOKEN 优先, 否则登录拿 session cookie"""
    token = args.scan_token or os.environ.get("SCAN_TOKEN")
    if token:
        return {"X-Scan-Token": token}
    username = args.username or os.environ.get("USERNAME", "admin")
    password = args.password or os.environ.get("PASSWORD")
    if not password:
        raise ARLReportError("[!] 缺少认证：请设置 SCAN_TOKEN 或 USERNAME/PASSWORD")
    resp = session.post(f"{args.base_url}/api/login",
                        json={"username": username, "password": password}, timeout=30)
    data = resp.json()
    if data.get("code") != 0:
        raise ARLReportError(f"[!] 登录失败: {data.get('msg')}")
    print(f"[*] 登录成功: {username}")
    return {}


def report_batch(session, args, items, batch_size=100):
    """POST /api/ports/report/batch, 单条失败不影响其他行"""
    total_created = total_updated = total_failed = 0
    all_errors = []
    for i in range(0, len(items), batch_size):
        chunk = items[i:i + batch_size]
        resp = session.post(
            f"{args.base_url}/api/ports/report/batch",
            json={"items": chunk},
            timeout=60,
        )
        data = resp.json()
        if resp.status_code == 401 and data.get("code") != 0:
            # 认证失效则重新登录一次后重试
            print("[!] 认证失效, 尝试重新认证...")
            session.headers.update(get_auth_headers(session, args))
            resp = session.post(f"{args.base_url}/api/ports/report/batch",
                                json={"items": chunk}, timeout=60)
            data = resp.json()
        if data.get("code") != 0:
            all_errors.append({"index": i, "reason": f"HTTP {resp.status_code}: {data.get('msg')}"})
            total_failed += len(chunk)
            continue
        d = data.get("data") or {}
        total_created += d.get("created", 0)
        total_updated += d.get("updated", 0)
        total_failed += d.get("failed", 0)
        all_errors.extend(d.get("errors") or [])
        print(f"[*] 已上报 {len(chunk)} 条: created={d.get('created', 0)} "
              f"updated={d.get('updated', 0)} failed={d.get('failed', 0)}")
    return total_created, total_updated, total_failed, all_errors


def main():
    ap = argparse.ArgumentParser(description="naabu 结果上报 ARL 端口接口")
    ap.add_argument("naabu_file", help="naabu -json 输出文件 (JSON Lines)")
    ap.add_argument("--base-url", default=BASE_URL, help="ARL 服务地址")
    ap.add_argument("--username", default=None)
    ap.add_argument("--password", default=None)
    ap.add_argument("--scan-token", default=None, help="服务端 SCAN_TOKEN(优先于登录)")
    ap.add_argument("--status", default="open", choices=["open", "closed", "unknown"],
                    help="上报的开放状态, 默认 open(存活)")
    ap.add_argument("--batch", type=int, default=100, help="每批上报条数")
    args = ap.parse_args()

    if not os.path.isfile(args.naabu_file):
        raise SystemExit(f"[!] 文件不存在: {args.naabu_file}")

    records = load_naabu(args.naabu_file)
    items = build_payload(records, default_status=args.status)
    print(f"[*] 读取 naabu 结果: 共 {len(records)} 条, 去重后待上报 {len(items)} 条(存活端口)")

    session = requests.Session()
    headers = get_auth_headers(session, args)  # 预登录/预取 token
    session.headers.update(headers)

    created, updated, failed, errors = report_batch(session, args, items, args.batch)
    print(f"[+] 上报完成: 新增(created)={created}, 更新(updated)={updated}, "
          f"失败(failed)={failed}, 明细错误={len(errors)} 条")
    for e in errors[:20]:
        print(f"    - 批次@{e.get('index')}: {e.get('reason')}")


if __name__ == "__main__":
    main()
