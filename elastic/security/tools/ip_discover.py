#!/usr/bin/env python3
# Licensed to Elasticsearch B.V. under one or more contributor
# license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright
# ownership. Elasticsearch B.V. licenses this file to you under
# the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""
Discover parameters for the security-ip-diagnostics challenge from indexed data, or verify them.

  Discover:  ip_discover.py discover --es http://localhost:9200 --target 'packetbeat-*,filebeat-*' --out ip-params.json
  Verify:    ip_discover.py verify   --es http://other:9200 --params ip-params.json

Discover enumerates the distinct values of one IP field, picks addresses, networks, ranges, value sets and time
windows from the real distribution, runs every request once, and records a digest of the result. Verify re-runs
the same requests on another cluster and reports every digest that differs, so that benchmark arms are compared
on identical, correct results. Standard library only.
"""

import argparse
import base64
import bisect
import datetime
import ipaddress
import json
import os
import random
import ssl
import sys
import urllib.error
import urllib.request

V4_MAPPED_BASE = 0xFFFF << 32
PRIVATE_NETWORKS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
WINDOWS = {"narrow": 96, "mid": 12, "broad": 2}
CIDR_LENGTHS = [8, 16, 20, 24, 28]
TERMS_SIZES = [10, 100, 1000, 9000, 20000, 65000]
RANGE_FRACTIONS = {"range_small": 0.001, "range_medium": 0.01, "range_large": 0.1}


class Client:
    def __init__(self, base, user, password, insecure, timeout):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json"}
        if user:
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            self.headers["Authorization"] = f"Basic {token}"
        self.context = None
        if insecure:
            self.context = ssl.create_default_context()
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE

    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.context) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:400]
            raise RuntimeError(f"HTTP {e.code} {method} {path[:80]}: {detail}") from e


def ip_key(text):
    addr = ipaddress.ip_address(text)
    if addr.version == 4:
        return V4_MAPPED_BASE | int(addr)
    return int(addr)


def key_to_text(key):
    if (key >> 32) == 0xFFFF:
        return str(ipaddress.IPv4Address(key & 0xFFFFFFFF))
    return str(ipaddress.IPv6Address(key))


def iso(ms):
    return datetime.datetime.fromtimestamp(ms / 1000.0, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(ms) % 1000:03d}Z"


def enumerate_values(client, target, field, max_distinct):
    values = {}
    after = None
    while True:
        comp = {"size": 10000, "sources": [{"ip": {"terms": {"field": field}}}]}
        if after:
            comp["after"] = after
        res = client.request("POST", f"/{target}/_search?request_cache=false", {"size": 0, "aggs": {"v": {"composite": comp}}})
        agg = res["aggregations"]["v"]
        for bucket in agg["buckets"]:
            values[ip_key(bucket["key"]["ip"])] = bucket["doc_count"]
        after = agg.get("after_key")
        if not agg["buckets"] or after is None or len(values) >= max_distinct:
            break
    return values


def time_filter(window):
    if window is None:
        return None
    return {"range": {"@timestamp": {"gte": window["gte"], "lte": window["lte"], "format": "strict_date_optional_time"}}}


def esql_time(window):
    if window is None:
        return ""
    return f'@timestamp >= "{window["gte"]}" AND @timestamp <= "{window["lte"]}"'


def search_request(target, window, ip_filter=None, aggs=None, must_have_field=None):
    filters = []
    tf = time_filter(window)
    if tf:
        filters.append(tf)
    if must_have_field:
        filters.append({"exists": {"field": must_have_field}})
    if ip_filter:
        filters.append(ip_filter)
    body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": filters}} if filters else {"match_all": {}}}
    if aggs:
        body["aggs"] = aggs
    return {"kind": "search", "path": f"/{target}/_search?request_cache=false", "body": body}


def esql_request(target, window, tail, where_extra=None):
    conds = [c for c in (esql_time(window), where_extra) if c]
    where = f" | WHERE {' AND '.join(conds)}" if conds else ""
    return {"kind": "esql", "path": "/_query", "body": {"query": f"FROM {target}{where} | {tail}"}}


def digest(entry, response):
    if entry["kind"] == "esql":
        values = response.get("values", [])
        return {"rows": len(values), "head": values[:5]}
    out = {"total": response["hits"]["total"]["value"]}
    for name, agg in response.get("aggregations", {}).items():
        if "value" in agg:
            out["value"] = agg["value"]
        elif "buckets" in agg:
            buckets = agg["buckets"]
            out["buckets"] = len(buckets)
            out["sum"] = sum(b["doc_count"] for b in buckets)
            out["head"] = [[b["key"], b["doc_count"]] for b in buckets[:5]]
    return out


def class_set(text):
    return set(text.split(",")) if text else set()


def classify_error(message):
    """Separates query rejection, circuit breaker failures and other errors."""
    if "maxClauseCount" in message or "too_many_clauses" in message:
        return "too_many_clauses"
    if "circuit_breaking_exception" in message:
        return "circuit_breaker"
    return "other"


def run_entry(client, entry):
    try:
        return digest(entry, client.request("POST", entry["path"], entry["body"]))
    except RuntimeError as e:
        return {"error": str(e)[:300], "error_class": classify_error(str(e))}


def discover(args):
    client = Client(args.es, args.user, args.password, args.insecure, args.timeout)
    rnd = random.Random(args.seed)
    target, field = args.target, args.field
    summary = client.request(
        "POST",
        f"/{target}/_search?request_cache=false",
        {
            "size": 0,
            "track_total_hits": True,
            "aggs": {
                "tmin": {"min": {"field": "@timestamp"}},
                "tmax": {"max": {"field": "@timestamp"}},
                "with_field": {"value_count": {"field": field}},
            },
        },
    )
    aggs = summary["aggregations"]
    tmin, tmax = aggs["tmin"]["value"], aggs["tmax"]["value"]
    if tmin is None or aggs["with_field"]["value"] == 0:
        sys.exit(f"No documents with [{field}] in [{target}]")
    counts = enumerate_values(client, target, field, args.max_distinct)
    keys = sorted(counts)
    cum = []
    running = 0
    for k in keys:
        running += counts[k]
        cum.append(running)
    total_values = running
    v4_keys = [k for k in keys if (k >> 32) == 0xFFFF]
    if not v4_keys:
        sys.exit("No IPv4 values found; CIDR classes need IPv4")
    min_count = min(counts.values())
    rare = sorted(k for k in keys if counts[k] == min_count)
    frequent = max(keys, key=lambda k: counts[k])

    def doc_weighted(pool=None):
        pool = pool or keys
        weights = [counts[k] for k in pool]
        return rnd.choices(pool, weights=weights, k=1)[0]

    def absent_near(base):
        for _ in range(10000):
            cand = base ^ rnd.randrange(1, 1 << 16)
            if cand not in counts:
                return cand
        raise RuntimeError("could not generate an absent address")

    windows = {"none": None}
    span = tmax - tmin
    for name, divisor in WINDOWS.items():
        width = max(60000.0, span / divisor)
        width = min(width, span) if span > 0 else 0
        start = tmin + (rnd.uniform(0, span - width) if span > width else 0)
        windows[name] = {"gte": iso(start), "lte": iso(start + width)}

    diagnostics = {}

    def term(value_text):
        return {"term": {field: value_text}}

    fixed_absent = key_to_text(absent_near(doc_weighted()))
    diagnostics["eq_absent"] = {n: search_request(target, w, term(fixed_absent)) for n, w in windows.items()}
    fixed_rare = key_to_text(rnd.choice(rare))
    diagnostics["eq_rare"] = {n: search_request(target, w, term(fixed_rare)) for n, w in windows.items()}
    fixed_frequent = key_to_text(frequent)
    diagnostics["eq_frequent"] = {n: search_request(target, w, term(fixed_frequent)) for n, w in windows.items()}

    for length in CIDR_LENGTHS:
        net = ipaddress.ip_network(f"{key_to_text(doc_weighted(v4_keys))}/{length}", strict=False)
        diagnostics[f"cidr_{length}"] = {n: search_request(target, w, term(str(net))) for n, w in windows.items()}
    private_should = {"bool": {"should": [term(c) for c in PRIVATE_NETWORKS], "minimum_should_match": 1}}
    diagnostics["cidr_private"] = {n: search_request(target, w, private_should) for n, w in windows.items()}
    not_private = {"bool": {"must_not": [term(c) for c in PRIVATE_NETWORKS]}}
    diagnostics["not_private"] = {n: search_request(target, w, not_private, must_have_field=field) for n, w in windows.items()}

    for cls, fraction in RANGE_FRACTIONS.items():
        target_docs = max(1, int(fraction * total_values))
        start_pos = rnd.randrange(0, len(keys))
        base = cum[start_pos - 1] if start_pos else 0
        end_pos = bisect.bisect_left(cum, base + target_docs)
        end_pos = min(end_pos, len(keys) - 1)
        lo, hi = key_to_text(keys[start_pos]), key_to_text(keys[end_pos])
        diagnostics[cls] = {n: search_request(target, w, {"range": {field: {"gte": lo, "lte": hi}}}) for n, w in windows.items()}

    present_pool = list(keys)
    for size in TERMS_SIZES:
        n_present = max(1, size // 10)
        present = rnd.sample(present_pool, min(n_present, len(present_pool)))
        absent = [absent_near(doc_weighted()) for _ in range(size - len(present))]
        values = [key_to_text(k) for k in present + absent]
        rnd.shuffle(values)
        diagnostics[f"terms_{size}"] = {n: search_request(target, w, {"terms": {field: values}}) for n, w in windows.items()}
        if size == 100:
            in_list = ", ".join(f'"{v}"' for v in values)

    def per_window(make):
        return {name: make(window) for name, window in windows.items()}

    diagnostics["agg_terms"] = per_window(lambda w: search_request(target, w, aggs={"a": {"terms": {"field": field, "size": 100}}}))
    diagnostics["agg_cardinality"] = per_window(lambda w: search_request(target, w, aggs={"a": {"cardinality": {"field": field}}}))
    for length in (16, 24):
        agg = {"a": {"ip_prefix": {"field": field, "prefix_length": length, "is_ipv6": False}}}
        diagnostics[f"agg_ip_prefix_{length}"] = per_window(lambda w, agg=agg: search_request(target, w, aggs=agg))

    cidr16 = str(ipaddress.ip_network(f"{key_to_text(doc_weighted(v4_keys))}/16", strict=False))
    count = "STATS c = COUNT(*)"
    by_ip = f"STATS c = COUNT(*) BY {field} | SORT c DESC, {field} ASC | LIMIT 100"
    by_prefix = f"EVAL p = IP_PREFIX({field}, 24, 48) | STATS c = COUNT(*) BY p | SORT c DESC, p ASC | LIMIT 100"
    diagnostics["esql_cidr_match"] = per_window(lambda w: esql_request(target, w, count, f'CIDR_MATCH({field}, "{cidr16}")'))
    diagnostics["esql_in_100"] = per_window(lambda w: esql_request(target, w, count, f"{field} IN ({in_list})"))
    diagnostics["esql_stats_by_ip"] = per_window(lambda w: esql_request(target, w, by_ip))
    diagnostics["esql_count_distinct"] = per_window(lambda w: esql_request(target, w, f"STATS d = COUNT_DISTINCT({field})"))
    diagnostics["esql_stats_by_ip_prefix"] = per_window(lambda w: esql_request(target, w, by_prefix))

    errors = 0
    error_classes = {}
    skipped = class_set(args.skip_classes)
    for cls, per_window in diagnostics.items():
        for window, entry in per_window.items():
            if cls in skipped:
                entry["expected"] = {"skipped": True}
                continue
            entry["expected"] = run_entry(client, entry)
            if "error" in entry["expected"]:
                errors += 1
                key = f"{cls}:{entry['expected']['error_class']}"
                error_classes[key] = error_classes.get(key, 0) + 1
                print(f"ERROR {cls}/{window} [{entry['expected']['error_class']}]: {entry['expected']['error']}", file=sys.stderr)

    top = sorted(keys, key=lambda k: counts[k], reverse=True)[:10]
    out = {
        "meta": {
            "target": target,
            "field": field,
            "seed": args.seed,
            "docs_with_field": aggs["with_field"]["value"],
            "distinct_values": len(keys),
            "enumeration_capped": len(keys) >= args.max_distinct,
            "ipv4_distinct": len(v4_keys),
            "min_value_count": min_count,
            "top10": [[key_to_text(k), counts[k]] for k in top],
            "time_min": iso(tmin),
            "time_max": iso(tmax),
            "es_version": client.request("GET", "/")["version"]["number"],
            "discovery_error_classes": error_classes,
        },
        "windows": windows,
        "diagnostics": diagnostics,
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(f"wrote {args.out}: {sum(len(v) for v in diagnostics.values())} requests, {errors} errors")
    return 1 if errors else 0


def verify(args):
    client = Client(args.es, args.user, args.password, args.insecure, args.timeout)
    with open(args.params, encoding="utf-8") as f:
        spec = json.load(f)
    mismatches = 0
    checked = 0
    only = class_set(args.only_classes)
    skipped = class_set(args.skip_classes)
    for cls, per_window in spec["diagnostics"].items():
        if cls in skipped or (only and cls not in only):
            continue
        for window, entry in per_window.items():
            actual = run_entry(client, entry)
            checked += 1
            if entry["expected"].get("skipped"):
                print(f"RESULT {cls}/{window} {json.dumps(actual)[:300]}")
            elif actual != entry["expected"]:
                mismatches += 1
                print(f"MISMATCH {cls}/{window}\n  expected {json.dumps(entry['expected'])[:300]}\n  actual   {json.dumps(actual)[:300]}")
    print(f"checked {checked} requests, {mismatches} mismatches")
    return 1 if mismatches else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("discover", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--es", required=True, help="Elasticsearch URL, for example http://localhost:9200")
        p.add_argument("--user", default=os.environ.get("ES_USER"))
        p.add_argument("--password", default=os.environ.get("ES_PASS"))
        p.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
        p.add_argument("--timeout", type=int, default=3600, help="request timeout in seconds")
        p.add_argument("--skip-classes", default="", help="comma separated classes that are built but not sent")
        if name == "discover":
            p.add_argument("--target", required=True, help="comma separated index or data stream patterns")
            p.add_argument("--field", default="source.ip")
            p.add_argument("--out", required=True)
            p.add_argument("--seed", type=int, default=13)
            p.add_argument("--max-distinct", type=int, default=2000000)
        else:
            p.add_argument("--params", required=True)
            p.add_argument("--only-classes", default="", help="comma separated classes to send; the others are skipped")
    args = parser.parse_args()
    sys.exit(discover(args) if args.command == "discover" else verify(args))


if __name__ == "__main__":
    main()
