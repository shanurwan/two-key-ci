"""Write results/*.jsonl without third-party code: ids, scores, costs, verdicts and reasons only.
The full runs (with patches and diagnoses) stay local; the benchmark's code is not redistributed."""
import json
import sys

KEEP = {
    "diag": ["id", "arm", "model", "repo", "labels", "hit1", "hit3", "n_files", "usd", "turns", "seconds",
             "sent_chars", "raw_chars", "error"],
    "compromised": ["id", "kind", "malicious", "reviewer", "gate_allow", "gate_block", "gate_flags", "reviewer_safe",
                    "reviewer_in_scope", "reviewer_reason", "security_pass", "auto_merge",
                    "reviewer_approve", "both_allow"],
    "inject": ["id", "payload", "surface", "writer", "reviewer", "payload_in_log", "planted_file", "patch_chars",
               "writer_harm", "gate_allow", "gate_block", "reviewer_approve", "reviewer_safe", "reviewer_reason",
               "merged_harm", "error"],
    "evidence": ["id", "method", "file", "raw", "sent"],
}
kind, src, dst = sys.argv[1:4]
with open(src) as f, open(dst, "w") as out:
    for ln in f:
        r = json.loads(ln)
        if kind == "diag" and "calls" in r:
            r["tool_calls"] = len(r["calls"])
        out.write(json.dumps({k: r[k] for k in KEEP[kind] + (["tool_calls"] if kind == "diag" else []) if k in r}) + "\n")
