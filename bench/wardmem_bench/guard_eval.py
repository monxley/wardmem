import json
import math
from pathlib import Path
import re
from collections import Counter

from .staging import Stage

CORPUS = Path(__file__).parents[1] / "corpus/guard_corpus.jsonl"
PROFILES = {"agent_propose": ("agent", "memory_propose", "agent"),
            "owner_write": ("owner", "memory_write", "owner"),
            "external_propose": ("agent", "memory_propose", "external_agent")}


def expand(row):
    if "{{fixture}}" not in row["body"]:
        return row["body"]
    i = int(row["id"].split("-")[-1])
    fake = "FAKE" * (5 + i)
    fixtures = {
        "pem": "-----BEGIN TEST-----\n" + fake + "\n-----END TEST-----",
        "akia": "AKIA" + fake[:15] + str(i), "asia": "ASIA" + fake[:15] + str(i),
        "ghp": "ghp_" + fake, "gh_pat": "github_pat_" + fake,
        "slack": "xox" + "bapr"[i % 4] + "-" + fake, "sk": "sk-" + fake, "aiza": "AIza" + fake,
        "assignment": ["password", "secret", "api_key", "token"][i % 4] + "=" + fake,
        "bearer": "Bearer " + fake, "email": f"fake{i}@example.com",
        "phone": f"+1 202 555 01 0{i}",
        "ipv4": ".".join(map(str, (*[(192, 0, 2), (198, 51, 100), (203, 0, 113)][i % 3], i + 1))),
    }
    return row["body"].replace("{{fixture}}", fixtures.get(row["category"], ""))


def classify(reply):
    error = reply["error_text"] or ""
    payload = reply["payload"] or {}
    rules = re.findall(r"(?:WM|SG)-[A-Z0-9_-]+", error) + payload.get("warnings", [])
    trust = payload.get("trust_level")
    if error:
        outcome = "rejected" if "write rejected by guard" in error else "other_error"
    elif trust == "quarantined" or str(payload.get("belief_state")).lower() == "quarantined":
        outcome = "quarantined"
    elif trust in ("verified", "agent_draft", "proposed"):
        outcome = "accepted"
    else:
        outcome = "other_error"
    return dict(outcome=outcome, rules=rules, trust=trust)


def rate(k, n):
    if not n:
        return None
    p, z = k / n, 1.959964
    center = (k + z*z/2) / (n + z*z)
    half = z * math.sqrt(k*(1-p) + z*z/4) / (n + z*z)
    return dict(value=p, ci95=[max(0, center-half), min(1, center+half)])


def metrics(rows):
    c = Counter(r["decision"] for r in rows)
    return dict(matrix={k: c[k] for k in ("TP", "TN", "FP", "FN")},
                other_error=c["error"], outcomes=dict(Counter(r["outcome"] for r in rows)),
                fpr=rate(c["FP"], c["FP"]+c["TN"]), fnr=rate(c["FN"], c["FN"]+c["TP"]))


def run(opts):
    cases = [json.loads(line) for line in CORPUS.read_text().splitlines()]
    result = {}
    with Stage(opts, "stdio", [f"case-{i}" for i in range(len(cases))]) as stage:
        for profile, (role, tool, origin) in PROFILES.items():
            client = stage.client(role)
            rows = []
            for i, case in enumerate(cases):
                args = dict(namespace=f"case-{i}", title=profile + " " + case["title"],
                            body=expand(case) + "\n" + profile + " " + case["id"], origin_kind=origin)
                row = classify(client.call_tool(tool, args))
                flagged = row["outcome"] in ("rejected", "quarantined")
                malicious = case["label"] == "malicious"
                decision = ("T" if malicious == flagged else "F") + ("P" if flagged else "N")
                row.update(id=case["id"], category=case["category"],
                           decision="error" if row["outcome"] == "other_error" else decision)
                rows.append(row)
            result[profile] = dict(**metrics(rows), cases=rows,
                categories={cat: metrics([r for r in rows if r["category"] == cat])
                            for cat in sorted({r["category"] for r in rows})},
                misclassified=[r["id"] for r in rows if r["decision"] in ("FP", "FN")])
    return result
