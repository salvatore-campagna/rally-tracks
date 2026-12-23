# Licensed to Elasticsearch B.V. under one or more contributor
# license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright
# ownership. Elasticsearch B.V. licenses this file to you under
# the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# 	http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

import hashlib
import json
import os

SYSLOG = "logs-system.syslog-*"
REDIS_SLOWLOG = "logs-redis.slowlog-*"
PAGE_SIZE = 2000
TOP_N = 20

_chosen_mac = None


async def _resolve_mac(es):
    """A host.mac term of median frequency among the terms of system.syslog. The terms are ordered by document count descending and
    key ascending, so equal data gives the same term in every run. A composite aggregation pages through all terms, because a terms
    aggregation cannot return the full list at this scale. Resolved once and cached."""
    global _chosen_mac
    if _chosen_mac is None:
        counts = []
        after = None
        while True:
            spec = {"sources": [{"mac": {"terms": {"field": "host.mac"}}}], "size": PAGE_SIZE}
            if after is not None:
                spec["after"] = after
            response = await es.perform_request(
                method="POST", path=f"/{SYSLOG}/_search", params={"request_cache": "false"}, body={"size": 0, "aggs": {"g": {"composite": spec}}}
            )
            agg = response["aggregations"]["g"]
            counts.extend((b["key"]["mac"], b["doc_count"]) for b in agg["buckets"])
            after = agg.get("after_key")
            if after is None or not agg["buckets"]:
                break
        counts.sort(key=lambda c: (-c[1], c[0]))
        _chosen_mac = counts[len(counts) // 2][0]
    return _chosen_mac


async def term_count(es, params):
    """Q2: documents of system.syslog that hold the chosen host.mac term, as a search with the request cache off."""
    mac = await _resolve_mac(es)
    response = await es.perform_request(
        method="POST",
        path=f"/{SYSLOG}/_search",
        params={"request_cache": "false"},
        body={"size": 0, "track_total_hits": True, "query": {"term": {"host.mac": mac}}},
    )
    return {"weight": 1, "unit": "ops", "hits": response["hits"]["total"]["value"]}


_value_counts = {}
_literals = {}
PREFIX_SHARE = 0.05
RANGE_SHARE = 0.05
TERMS_COUNT = 8


async def _value_counts_of(es, index, field):
    """Every (term, document count) pair of a field, in term byte order. A composite aggregation pages through all terms. Cached."""
    key = (index, field)
    if key not in _value_counts:
        counts = []
        after = None
        while True:
            spec = {"sources": [{"v": {"terms": {"field": field}}}], "size": PAGE_SIZE}
            if after is not None:
                spec["after"] = after
            response = await es.perform_request(
                method="POST", path=f"/{index}/_search", params={"request_cache": "false"}, body={"size": 0, "aggs": {"g": {"composite": spec}}}
            )
            agg = response["aggregations"]["g"]
            counts.extend((b["key"]["v"], b["doc_count"]) for b in agg["buckets"])
            after = agg.get("after_key")
            if after is None or not agg["buckets"]:
                break
        counts.sort(key=lambda c: c[0].encode("utf-8"))
        _value_counts[key] = counts
    return _value_counts[key]


def _frequency_order(counts):
    return sorted(counts, key=lambda c: (-c[1], c[0].encode("utf-8")))


def _literal_for(kind, counts):
    """The query literal of a kind, from the full term list only, so equal data gives the same literal on every arm.

    term: the term of median frequency. terms: TERMS_COUNT terms around that rank. prefix: the shortest prefix of the median term
    that matches at most PREFIX_SHARE of the documents. range: the term interval around the median document position that holds about
    RANGE_SHARE of the documents, bounds inclusive. absent: the median term with a suffix that no term has."""
    by_frequency = _frequency_order(counts)
    middle = len(by_frequency) // 2
    median = by_frequency[middle][0]
    total = sum(c for _, c in counts)
    if kind == "term":
        return median
    if kind == "terms":
        low = max(0, middle - TERMS_COUNT // 2)
        return sorted(v for v, _ in by_frequency[low : low + TERMS_COUNT])
    if kind == "prefix":
        for length in range(1, len(median) + 1):
            prefix = median[:length]
            if sum(c for v, c in counts if v.startswith(prefix)) <= PREFIX_SHARE * total:
                return prefix
        return median
    if kind == "range":
        target_low = total * (0.5 - RANGE_SHARE / 2)
        target_high = total * (0.5 + RANGE_SHARE / 2)
        running = 0
        low_term, high_term = counts[0][0], counts[-1][0]
        found_low = False
        for term, count in counts:
            running += count
            if not found_low and running >= target_low:
                low_term, found_low = term, True
            if running >= target_high:
                high_term = term
                break
        return [low_term, high_term]
    if kind == "absent":
        known = {v for v, _ in counts}
        candidate = median + "~absent"
        while candidate in known:
            candidate += "~"
        return candidate
    raise ValueError(f"unknown query kind [{kind}]")


def _query_for(kind, field, literal):
    if kind in ("term", "absent"):
        return {"term": {field: literal}}
    if kind == "terms":
        return {"terms": {field: literal}}
    if kind == "prefix":
        return {"prefix": {field: {"value": literal}}}
    return {"range": {field: {"gte": literal[0], "lte": literal[1]}}}


async def string_query(es, params):
    """A filter on one string field with a literal taken from the data: term, terms, prefix, range, or an absent term. The task runs a
    search with track_total_hits and the request cache off. It reports the hit count and a digest of the literal, so that equal data
    shows equal hits and the same literal on every arm. The resolved literals are also written once to the load driver."""
    index, field, kind = params["index"], params["field"], params["kind"]
    key = (index, field, kind)
    if key not in _literals:
        counts = await _value_counts_of(es, index, field)
        _literals[key] = _literal_for(kind, counts)
        out_dir = os.path.expanduser(params.get("output-dir", "~/columnar-vocabulary"))
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, f"literals-{params.get('label', 'unnamed')}.json")
        known = json.load(open(path)) if os.path.exists(path) else {}
        known[f"{index}|{field}|{kind}"] = {"literal": _literals[key], "distinct": len(counts), "docs": sum(c for _, c in counts)}
        with open(path, "w") as out:
            json.dump(known, out, indent=1)
    literal = _literals[key]
    response = await es.perform_request(
        method="POST",
        path=f"/{index}/_search",
        params={"request_cache": "false"},
        body={"size": 0, "track_total_hits": True, "query": _query_for(kind, field, literal)},
    )
    return {"weight": 1, "unit": "ops", "hits": response["hits"]["total"]["value"], "literal": _digest(literal)[:12]}


async def validate_columns(es, params):
    """Writes the evidence of identical data across arms for a list of columns: for each {index, field}, the document total, the number of
    distinct terms and a digest of the complete term and count list. The file is on the load driver. It is not a timed task."""
    name = params.get("label", "unnamed")
    out_dir = os.path.expanduser(params.get("output-dir", "~/columnar-vocabulary"))
    os.makedirs(out_dir, exist_ok=True)
    result = {"name": name, "columns": {}}
    for column in params["columns"]:
        counts = await _value_counts_of(es, column["index"], column["field"])
        response = await es.perform_request(method="POST", path=f"/{column['index']}/_count", body={"query": {"exists": {"field": column["field"]}}})
        result["columns"][f"{column['index']}|{column['field']}"] = {
            "distinct": len(counts),
            "docs": sum(c for _, c in counts),
            "docs_with_field": response["count"],
            "hash": _digest(counts),
        }
    with open(os.path.join(out_dir, f"validation-{name}.json"), "w") as out:
        json.dump(result, out, indent=2)
    return {"weight": 1, "unit": "ops"}


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


async def _composite(es, index, fields):
    sources = [{field: {"terms": {"field": field, "missing_bucket": True}}} for field in fields]
    after = None
    buckets = []
    pages = 0
    while True:
        spec = {"sources": sources, "size": PAGE_SIZE}
        if after is not None:
            spec["after"] = after
        response = await es.perform_request(
            method="POST", path=f"/{index}/_search", params={"request_cache": "false"}, body={"size": 0, "aggs": {"g": {"composite": spec}}}
        )
        agg = response["aggregations"]["g"]
        pages += 1
        buckets.extend((tuple(b["key"][f] for f in fields), b["doc_count"]) for b in agg["buckets"])
        after = agg.get("after_key")
        if after is None or not agg["buckets"]:
            return sorted(buckets, key=lambda b: (-b[1], tuple("" if k is None else str(k) for k in b[0]))), pages


def _tie_aware(full, timed_rows, columns):
    """Compares a timed top N with the complete ranking: groups above the cutoff count must match exactly, groups at the cutoff count
    may be any members of that tie."""
    if len(full) < TOP_N:
        return {"checked": False, "reason": "fewer groups than the limit"}
    cutoff = full[TOP_N - 1][1]
    above = {tuple(b[0]): b[1] for b in full if b[1] > cutoff}
    tie = {tuple(b[0]) for b in full if b[1] == cutoff}
    count_at = columns.index("c") if "c" in columns else columns.index("count")
    timed = {tuple(v for i, v in enumerate(r) if i != count_at): r[count_at] for r in timed_rows}
    return {
        "checked": True,
        "cutoff_count": cutoff,
        "tie_size": len(tie),
        "above_cutoff_equal": {k: v for k, v in timed.items() if v > cutoff} == above,
        "tie_members_valid": all(k in tie for k, v in timed.items() if v == cutoff),
    }


async def validate(es, params):
    """Retrieves every group of Q1, Q3 and Q4 by paging composite aggregations until the server returns no after_key, counts the
    documents of Q2 and writes the result, with the tie-aware check of each timed top 20, to a JSON file on the load driver.
    The file is the evidence of identical results across arms. It is not a timed task."""
    name = params.get("label", "unnamed")
    out_dir = os.path.expanduser(params.get("output-dir", "~/columnar-vocabulary"))
    os.makedirs(out_dir, exist_ok=True)
    mac = await _resolve_mac(es)
    total = (await es.perform_request(method="POST", path="/logs-*/_count"))["count"]
    syslog = (await es.perform_request(method="POST", path=f"/{SYSLOG}/_count"))["count"]
    matching = (await es.perform_request(method="POST", path=f"/{SYSLOG}/_count", body={"query": {"term": {"host.mac": mac}}}))["count"]
    result = {"name": name, "mac": mac, "docs_logs": total, "docs_syslog": syslog, "Q2": {"matching_docs": matching, "selectivity": matching / syslog}}
    timed_queries = {
        "Q1": ("logs-*", ["agent.version", "agent.type", "agent.hostname"], params["q1-query"]),
        "Q3": (SYSLOG, ["host.mac"], f"FROM {SYSLOG} | STATS c=count(*) BY host.mac | SORT c DESC | LIMIT {TOP_N}"),
        "Q4": (REDIS_SLOWLOG, ["redis.slowlog.args"], f"FROM {REDIS_SLOWLOG} | STATS c=count(*) BY redis.slowlog.args | SORT c DESC | LIMIT {TOP_N}"),
    }
    for query_id, (index, fields, esql) in timed_queries.items():
        groups, pages = await _composite(es, index, fields)
        timed = await es.perform_request(method="POST", path="/_query", params={"format": "json"}, body={"query": esql})
        result[query_id] = {
            "groups": len(groups),
            "sum_doc_count": sum(g[1] for g in groups),
            "pages": pages,
            "hash": _digest(groups),
            "tie_check_against_timed_query": _tie_aware(groups, timed.get("values", []), [c["name"] for c in timed.get("columns", [])]),
        }
    result["Q1"]["complete"] = result["Q1"]["sum_doc_count"] == total
    with open(os.path.join(out_dir, f"validation-{name}.json"), "w") as out:
        json.dump(result, out, indent=2)
    return {"weight": 1, "unit": "ops"}
