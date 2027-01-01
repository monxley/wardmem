def number(value):
    return "—" if value is None else f"{value:.3f}"


def interval(rate):
    if not rate:
        return "—"
    lo, hi = rate["ci95"]
    return f"{rate['value']:.1%} ({lo:.1%}–{hi:.1%})"


def table(headers, rows):
    def line(cells):
        return "| " + " | ".join(map(str, cells)) + " |"
    return "\n".join([line(headers), line(["---"]*len(headers)), *map(line, rows)])


def timing(row):
    return [row["ops"], row["errors"], *[number(row.get(k)) for k in ("p50", "p95", "p99")]]


def markdown(doc):
    parts = [f"# Wardmem {doc['kind']}", f"{doc['created_at']} · {doc['wardmem']['version']} · "
             f"`{doc['wardmem']['git_sha']}`", "Latency in ms. Memory in KiB."]
    sections = doc["results"] if doc["kind"] == "baseline" else {doc["kind"]: doc["results"]}
    columns = ["Calls", "Errors", "p50", "p95", "p99"]
    for kind, data in sections.items():
        parts.append("## " + kind.title())
        if kind == "guard":
            rows = []
            for name, profile in data.items():
                for group, r in [("All", profile), *profile["categories"].items()]:
                    rows.append([name, group, *[r["matrix"][k] for k in ("TP", "TN", "FP", "FN")],
                                 r["other_error"], interval(r["fpr"]), interval(r["fnr"])])
            parts.append(table(["Profile", "Category", "TP", "TN", "FP", "FN", "Errors",
                                "FPR (95% CI)", "FNR (95% CI)"], rows))
        elif kind == "latency":
            parts.append(table(["Transport", "Tool", *columns, "Mean", "Min", "Max"],
                ([transport, name, *timing(row), *[number(row.get(k)) for k in ("mean", "min", "max")]]
                 for transport, tools in data.items() for name, row in tools.items())))
        elif kind == "memory":
            parts.append(f"{data['transport']} · {data['ops']} calls · {data['errors']} errors")
            parts.append(table(["Phase", "VmRSS", "Rss", "Pss"],
                ([name, *[row.get(k, "—") for k in ("VmRSS", "Rss", "Pss")]]
                 for name, row in [("Idle", data["idle_kib"]), ("Peak", data["peak_kib"]) ])))
        elif kind == "throughput":
            runs = data["runs"] if isinstance(data, dict) else data
            parts.append(table(["Transport", "Tool", "Workers", "Successes/s", *columns],
                ([r["transport"], r["tool"], r["concurrency"], number(r["ops_s"]), *timing(r)]
                 for r in runs)))
        elif kind == "soak":
            windows = data["windows"]
            parts.append(f"{data['ops']} calls · {data['errors']} errors · "
                         f"verify **{'passed' if data['verify']['ok'] else 'failed'}** "
                         f"({data['verify']['entries']} entries)")
            parts.append(table(["End (s)", "Calls", "Errors", "VmRSS", "Pss"],
                ([number(w["seconds"]), w["ops"], w["errors"], w["rss_kib"].get("VmRSS", "—"),
                  w["rss_kib"].get("Pss", "—")] for w in windows)))
            parts.append(table(["End (s)", "Tool", *columns],
                ([number(w["seconds"]), name, *timing(row)] for w in windows
                 for name, row in w["tools"].items())))
            if len(windows) >= 2:
                first, last = windows[0], windows[-1]
                if all("VmRSS" in w["rss_kib"] for w in (first, last)):
                    delta = last["rss_kib"]["VmRSS"] - first["rss_kib"]["VmRSS"]
                    parts.append(f"First to last window RSS drift {delta:+d} KiB.")
                shared = sorted(first["tools"].keys() & last["tools"].keys())
                parts.append(table(["Tool", "Last minus first p95 (ms)"],
                    ([name, number(last["tools"][name]["p95"] - first["tools"][name]["p95"])]
                     for name in shared if all("p95" in w["tools"][name] for w in (first, last)))))
    return "\n\n".join(parts) + "\n"
