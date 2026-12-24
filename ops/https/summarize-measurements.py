#!/usr/bin/env python3
"""HC09 metadata-only summary. Standard library; no browsers/network/decryption.

Usage: python ops/https/summarize-measurements.py E:/.../run-directory
       python ops/https/summarize-measurements.py --compare RUN_A RUN_B [...]
The second form puts the traffic shape of summarized runs side by side: use it
for before/after of one change and for repeatability of one build.
Short/failed/incomplete runs remain evidence but never qualify as full PASS.
"""
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def jsonl(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]


def stats(values):
    values = sorted(values)
    if not values:
        return {"n": 0}
    return {"n": len(values), "min": values[0], "p50": values[math.ceil(len(values) * .5) - 1], "p95": values[math.ceil(len(values) * .95) - 1], "max": values[-1], "mean": sum(values) / len(values)}


FIRST = 30


def flow(events, unit, size_field):
    """Shape of a stream: what an observer can measure without any keys.

    `unit` is tls_record (visible on the wire) or ws_frame (our inner steps:
    multistream, Noise, Yamux). Frame headers are timestamped, so gaps compare.
    """
    items = [e for e in events if e["kind"] == unit]
    connections = collections.OrderedDict()
    for e in items:
        if e["phase"] == "cold_handshakes":
            connections.setdefault(e["connection"], []).append(e)
    first = []
    for position in range(FIRST):
        row = [(c[position], c[position - 1] if position else None) for c in connections.values() if len(c) > position]
        if not row:
            break
        directions = collections.Counter(e["direction"] for e, _ in row)
        first.append({
            "position": position + 1,
            "connections": len(row),
            "direction": directions.most_common(1)[0][0],
            "direction_agreement": directions.most_common(1)[0][1] / len(row),
            "bytes": stats([e[size_field] for e, _ in row]),
            "gap_ms": stats([(e["elapsed_us"] - before["elapsed_us"]) / 1000 for e, before in row if before]),
        })
    by_phase = {}
    for name in ("cold_handshakes", "messages", "idle"):
        by_phase[name] = {}
        for direction in ("up", "down"):
            chosen = [e for e in items if e["phase"] == name and e["direction"] == direction]
            gaps = []
            last = {}
            for e in chosen:
                if e["connection"] in last:
                    gaps.append((e["elapsed_us"] - last[e["connection"]]) / 1000)
                last[e["connection"]] = e["elapsed_us"]
            sizes = collections.Counter(e[size_field] for e in chosen)
            by_phase[name][direction] = {"bytes": stats([e[size_field] for e in chosen]), "gap_ms": stats(gaps), "most_common_sizes": [list(item) for item in sizes.most_common(8)]}
    # Bursts separated by over a second; a spread near 0 means a strict timer.
    idle = sorted(e["elapsed_us"] for e in items if e["phase"] == "idle")
    starts = [t for i, t in enumerate(idle) if i == 0 or t - idle[i - 1] > 1_000_000]
    periods = [(b - a) / 1_000_000 for a, b in zip(starts, starts[1:])]
    mean = sum(periods) / len(periods) if periods else 0
    deviation = math.sqrt(sum((p - mean) ** 2 for p in periods) / len(periods)) if periods else None
    return {"first_units": first, "phases": by_phase, "idle_burst_period_s": stats(periods), "idle_burst_period_variation": deviation / mean if mean else None}


def shape_lines(mode):
    """Markdown tables of one mode's visible records and inner frames."""
    lines = []
    for title, key in (("TLS records", "tls_flow"), ("WebSocket frames inside TLS", "ws_flow")):
        shape = mode.get(key)
        if not shape or not shape["first_units"]:
            continue
        lines += ["", f"## {mode['mode']}: first {FIRST} {title}", "", "| # | Direction (agreement) | Bytes min / p50 / max | Gap p50 / p95 ms | n |", "|---:|---|---:|---:|---:|"]
        for row in shape["first_units"]:
            b, g = row["bytes"], row["gap_ms"]
            gap = f"{g['p50']:.3f} / {g['p95']:.3f}" if g["n"] else "-"
            lines.append(f"| {row['position']} | {row['direction']} ({row['direction_agreement']:.0%}) | {b['min']} / {b['p50']} / {b['max']} | {gap} | {row['connections']} |")
        lines += ["", "| Phase, direction | n | Bytes p50 / p95 | Gap p50 / p95 ms | Most common sizes (count) |", "|---|---:|---:|---:|---|"]
        for phase, directions in shape["phases"].items():
            for direction, row in directions.items():
                b, g = row["bytes"], row["gap_ms"]
                if b["n"]:
                    gap = f"{g['p50']:.1f} / {g['p95']:.1f}" if g["n"] else "-"
                    sizes = ", ".join(f"{size} ({count})" for size, count in row["most_common_sizes"])
                    lines.append(f"| {phase}, {direction} | {b['n']} | {b['p50']} / {b['p95']} | {gap} | {sizes} |")
        period, variation = shape["idle_burst_period_s"], shape["idle_burst_period_variation"]
        if period["n"]:
            lines += ["", f"Idle bursts: period p50 {period['p50']:.2f} s, min {period['min']:.2f}, max {period['max']:.2f}, relative deviation {variation:.3f} (0 = strict timer), n={period['n']}."]
    return lines


def compare(directories, output):
    runs = [(p.resolve().name, read_json(p / "measurement-summary.json")) for p in directories]
    names = [name if [n for n, _ in runs].count(name) == 1 else f"{p.resolve().parent.name}/{name}" for p, (name, _) in zip(directories, runs)]
    lines = ["# Traffic shape comparison", "", "Columns: " + "; ".join(f"{n} = {p}" for n, p in zip(names, directories))]
    for kind in ("wss", "legacy"):
        modes = [next((m for m in data["modes"] if m["mode"] == kind), None) for _, data in runs]
        if not all(modes):
            continue
        lines += ["", f"## {kind}", "", "| Metric | " + " | ".join(names) + " |", "|---|" + "---:|" * len(names)]
        def row(title, value):
            lines.append(f"| {title} | " + " | ".join(str(value(m)) for m in modes) + " |")
        def number(*keys, scale=1):
            def read(mode):
                for key in keys:
                    mode = mode.get(key) if isinstance(mode, dict) else None
                return "-" if mode is None else f"{mode / scale:.3f}".rstrip("0").rstrip(".")
            return read
        row("JA4", lambda m: ", ".join(m["ja4"]) or "-")
        for metric, title in (("cold_handshake_ms", "Cold connect"), ("recipient_commit_observed_ms", "Message commit"), ("sender_ack_observed_ms", "Message ACK")):
            for q in ("p50", "p95"):
                row(f"{title} {q}, ms", number(metric, q))
        row("Wire / plaintext", number("message_bytes", "total_wire_to_plaintext_ratio"))
        row("Idle bytes per minute", lambda m: "-" if m["idle_bytes_per_minute"] is None else f"{m['idle_bytes_per_minute']:.0f}")
        row("Idle period p50, s", number("tls_flow", "idle_burst_period_s", "p50"))
        row("Idle period deviation", number("tls_flow", "idle_burst_period_variation"))
        for key, title in (("tls_flow", "TLS record"), ("ws_flow", "WS frame")):
            for position in range(max(len(m[key]["first_units"]) for m in modes)):
                def cell(m):
                    units = m[key]["first_units"]
                    return f"{units[position]['direction']} {units[position]['bytes']['p50']}" if position < len(units) else "-"
                row(f"{title} {position + 1}", cell)
    text = "\n".join(lines) + "\n"
    if output:
        output.write_text(text, encoding="utf-8")
    print(text)
    return 0


def summarize_mode(directory):
    events = jsonl(directory / "events.jsonl")
    samples = jsonl(directory / "process-samples.jsonl")
    manifest = next((e for e in events if e["kind"] == "manifest"), {})
    complete = next((e for e in events if e["kind"] == "complete"), {})
    cold = [e for e in events if e["kind"] == "cold_handshake"]
    messages = [e for e in events if e["kind"] == "message" and e["phase"] == "messages"]
    records = [e for e in events if e["kind"] == "tls_record"]
    hellos = [e for e in events if e["kind"] == "client_hello" and e["phase"] == "cold_handshakes"]
    errors = [e for e in events if e["kind"] == "capture_error"]
    idle = next((e for e in events if e["kind"] == "idle_complete"), {})
    exit_code = int((directory / "exit-code.txt").read_text()) if (directory / "exit-code.txt").exists() else None
    snapshots = {e["point"]: e["gateway"] for e in events if e["kind"] == "counter_snapshot"}
    before, after = snapshots.get("messages_before", {}), snapshots.get("messages_after", {})
    wire = {direction: after.get(direction, 0) - before.get(direction, 0) for direction in ("up_bytes", "down_bytes")}
    received = sum(e["plaintext_bytes"] for e in messages)
    wire["synthetic_plaintext_bytes"] = received
    wire["total_wire_to_plaintext_ratio"] = (wire["up_bytes"] + wire["down_bytes"]) / received if received else None
    fingerprint_variants = collections.Counter(json.dumps({k: e[k] for k in ("legacy_version", "cipher_suites", "extension_types", "supported_versions", "supported_groups", "sni", "alpn_offered", "has_pre_shared_key", "has_early_data")}, sort_keys=True) for e in hellos)
    nginx = []
    for path in sorted(directory.glob("nginx-*/access.jsonl")):
        nginx.extend(jsonl(path))
    upgrades = [r for r in nginx if r.get("status") == 101]
    good_tls = all(r.get("tls") == "TLSv1.3" and r.get("alpn") == "http/1.1" for r in upgrades)
    violations = []
    if exit_code != 0:
        violations.append("native fixture did not report exit 0")
    if not complete.get("all_application_assertions_passed"):
        violations.append("final durable application assertions missing")
    if not manifest.get("full_measurement"):
        violations.append("short smoke fixture is not a full measurement")
    if len(cold) != 30 or len(messages) != 100:
        violations.append("requires exactly 30 cold handshakes and 100 measured messages")
    if collections.Counter(e["plaintext_bytes"] for e in messages) != {32: 25, 256: 25, 1024: 25, 4096: 25}:
        violations.append("message size workload differs from declared baseline")
    if idle.get("actual_ms", 0) < 900_000:
        violations.append("actual desktop idle is shorter than 900 seconds")
    if errors:
        violations.append("capture parser errors present")
    if manifest.get("mode") == "wss":
        if len(hellos) != 30 or any(e.get("has_pre_shared_key") or e.get("has_early_data") for e in hellos):
            violations.append("30 observed non-resumed ClientHellos required")
        if not good_tls or len(upgrades) < 31:
            violations.append("actual nginx TLS1.3 + http/1.1 upgraded session evidence missing")
    native = [s for s in samples if s.get("kind") == "native_fixture" and "working_set_bytes" in s]
    idle_samples = [s for s in native if s["phase"] == "idle"]
    if len(idle_samples) < 850:
        violations.append("insufficient independent one-second idle process samples")
    idle_records = [e for e in records if e["phase"] == "idle"]
    tls_flow = flow(events, "tls_record", "wire_bytes")
    intervals = {d: tls_flow["phases"]["idle"][d]["gap_ms"] for d in ("up", "down")}
    idle_seconds = idle.get("actual_ms", 0) / 1000
    return {
        "directory": directory.name, "mode": manifest.get("mode"), "full_pass": not violations,
        "limitations_or_failures": violations, "exit_code": exit_code,
        "cold_handshake_ms": stats([e["connect_us"] / 1000 for e in cold if "connect_us" in e]),
        "recipient_commit_observed_ms": stats([e["commit_us"] / 1000 for e in messages]),
        "sender_ack_observed_ms": stats([e["ack_us"] / 1000 for e in messages]),
        "latency_resolution": "ACK/connect include 5 ms polling + command latency. Commit notification follows durable DB commit and synthetic CLI output; instrumentation overhead included.",
        "message_bytes": wire, "idle": idle,
        "native_idle_rss_bytes": stats([s["working_set_bytes"] for s in idle_samples]),
        "native_all_rss_bytes": stats([s["working_set_bytes"] for s in native]),
        "native_idle_private_bytes": stats([s["private_bytes"] for s in idle_samples]),
        "native_idle_handles": stats([s["handle_count"] for s in idle_samples]),
        "native_idle_os_threads": stats([s["os_threads"] for s in idle_samples]),
        "nginx_idle_rss_bytes": stats([s["working_set_bytes"] for s in samples if s.get("kind") == "nginx_primary" and s.get("phase") == "idle" and "working_set_bytes" in s]),
        "memory_scope": "Native fixture = two nodes plus bounded stream instrumentation; nginx separate. OS threads/handles are not Tokio task counts/Unix FD counts.",
        "client_hello_variants": [{"count": n, "fields": json.loads(fields)} for fields, n in fingerprint_variants.items()],
        "tls_record_wire_bytes": stats([e["wire_bytes"] for e in records]),
        "idle_tls_record_interarrival_ms": intervals,
        "idle_ws_opcode_counts": dict(collections.Counter(str(e["opcode"]) for e in events if e["kind"] == "ws_frame" and e["phase"] == "idle")),
        "idle_ping_interpretation": "WS opcode 9/10 identifies control ping/pong only. Encrypted libp2p ping is not identified from TLS lengths/timing.",
        "nginx_upgrades": len(upgrades), "nginx_tls_alpn_verified": good_tls and bool(upgrades),
        "capture_errors": errors,
        "partial_records_at_close": [e for e in events if e["kind"] == "partial_record_at_close"],
        "packet_sizes": "NOT_RUN: Windows pktmon loopback probe observed zero packets; stream read chunks are not packets",
        "ja4": sorted({e["ja4"] for e in hellos if "ja4" in e}),
        # Permuted extensions make JA3 differ per connection; JA4 is the stable one.
        "ja3": sorted({hashlib.md5(e["ja3_string"].encode(), usedforsecurity=False).hexdigest() for e in hellos if "ja3_string" in e}),
        "client_hello_record_bytes": stats([e["record_bytes"] for e in hellos if "record_bytes" in e]),
        "tls_flow": tls_flow,
        "ws_flow": flow(events, "ws_frame", "payload_bytes"),
        "idle_bytes_per_minute": sum(e["wire_bytes"] for e in idle_records) * 60 / idle_seconds if idle_seconds and idle_records else None,
        "browser_reference": "JA4 reference and its sources: reports/C2_ADR.md; no browser was started",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="+")
    parser.add_argument("--compare", action="store_true", help="compare already summarized runs")
    parser.add_argument("--output", type=Path, help="also write the comparison here")
    args = parser.parse_args()
    if args.compare:
        return compare(args.directory, args.output)
    if len(args.directory) != 1:
        parser.error("summarize exactly one run, or use --compare")
    root = args.directory[0].resolve()
    modes = [summarize_mode(p) for p in sorted(root.iterdir()) if p.is_dir() and (p / "events.jsonl").exists() and any(e["kind"] == "manifest" for e in jsonl(p / "events.jsonl"))]
    stable = read_json(root / "source-stability.json").get("unchanged", False) if (root / "source-stability.json").exists() else False
    filters = [e for p in root.glob("*/events.jsonl") for e in jsonl(p) if e["kind"] == "filter_complete"]
    full_pass = stable and len(modes) == 2 and {m["mode"] for m in modes} == {"legacy", "wss"} and all(m["full_pass"] for m in modes) and bool(filters)
    result = {"schema": 1, "full_comparable_run_pass": full_pass, "source_unchanged": stable, "modes": modes, "filter_evidence": filters, "scope": "Isolated loopback TLS443 application gateway with OS localhost resolver exception. Does not constrain unrelated system sockets or prove provider-wide DPI bypass. Direct application-hop performance; separate circuit tests cover relay correctness."}
    by_mode = {m["mode"]: m for m in modes}
    if {"wss", "legacy"} <= by_mode.keys():
        result["wss_vs_legacy"] = {}
        for field in ("cold_handshake_ms", "recipient_commit_observed_ms", "sender_ack_observed_ms", "native_idle_rss_bytes"):
            a, b = by_mode["wss"][field], by_mode["legacy"][field]
            if a["n"] and b["n"]:
                result["wss_vs_legacy"][field] = {"p50_ratio": a["p50"] / b["p50"] if b["p50"] else None, "p95_ratio": a["p95"] / b["p95"] if b["p95"] else None}
    (root / "measurement-summary.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = ["# HC09 native measurement summary", "", f"Full comparable run: {'PASS' if full_pass else 'INCOMPLETE / NOT QUALIFIED'}", "", result["scope"], "", "| Mode | Cold n / p50 / p95 ms | Commit p50 / p95 ms | ACK p50 / p95 ms | Idle seconds | Idle native RSS p50 MiB |", "|---|---:|---:|---:|---:|---:|"]
    def pair(value):
        return f"{value['p50']:.3f} / {value['p95']:.3f}" if value["n"] else "NOT_RUN"
    for mode in modes:
        c = mode["cold_handshake_ms"]
        rss = mode["native_idle_rss_bytes"]
        lines.append(f"| {mode['mode']} | {c['n']} / {pair(c)} | {pair(mode['recipient_commit_observed_ms'])} | {pair(mode['sender_ack_observed_ms'])} | {mode['idle'].get('actual_ms',0)/1000:.3f} | {rss.get('p50',0)/1048576:.2f} |")
    lines += ["", "TLS records are not packets. Packet sizes remain NOT_RUN because the available Windows loopback capture probe returned zero packets. Record lengths, directions and gaps below are what a passive observer can derive; they prove no bypass of any filter.", "", "ACK/connect observations include 5 ms polling plus local command processing. Native RSS includes both nodes and instrumentation; nginx RSS is separate in JSON. Same workload, source hashes, executable hash and all failed run logs must accompany this table."]
    for mode in modes:
        if mode["limitations_or_failures"]:
            lines += ["", f"{mode['mode']}: " + "; ".join(mode["limitations_or_failures"])]
    for mode in modes:
        lines += ["", f"{mode['mode']} ClientHello: JA4 {', '.join(mode['ja4']) or 'none'}; {len(mode['ja3'])} distinct JA3; record bytes p50 {mode['client_hello_record_bytes'].get('p50', '-')}."]
        lines += shape_lines(mode)
    (root / "measurement-summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    index = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "capture-index.json":
            index.append({"path": path.relative_to(root).as_posix(), "bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    (root / "capture-index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"full_comparable_run_pass": full_pass, "modes": len(modes), "summary": str(root / "measurement-summary.md")}))
    return 0 if full_pass else 2


if __name__ == "__main__":
    raise SystemExit(main())
