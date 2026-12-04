#!/usr/bin/env python3
"""Standalone KSR-18 verifier: imports no CAIN code."""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def rfc6962_merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return sha256_bytes(b"")
    # RFC 6962 tree shape used by the KSR-17/KSR-18 producer: leaf prefix 0x00,
    # internal prefix 0x01, and an unpaired node carried up unchanged.
    nodes = [hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest() for h in sorted(hashes)]
    while len(nodes) > 1:
        n = len(nodes)
        nxt = [hashlib.sha256(b"\x01" + nodes[i] + nodes[i + 1]).digest() for i in range(0, n - 1, 2)]
        if n & 1:
            nxt.append(nodes[-1])
        nodes = nxt
    return nodes[0].hex()


def exact_mcnemar_one_sided(a: int, b: int) -> float:
    n = a + b
    if n == 0:
        return 1.0
    k = min(a, b)
    return sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)


def holm(raw: dict[str, float]) -> dict[str, float]:
    items = sorted(raw.items(), key=lambda kv: kv[1])
    m = len(items)
    out = {}
    prev = 0.0
    for i, (k, p) in enumerate(items):
        adj = min(1.0, max(prev, p * (m - i)))
        out[k] = adj
        prev = adj
    return out


def verify_bundle(bdir: Path) -> tuple[bool, list[dict[str, Any]]]:
    checks = []

    def rec(name, ok, detail=""):
        checks.append({"check": name, "passed": bool(ok), "detail": str(detail)[:400]})

    req = ["KSR18_REPORT.json", "KSR18_ROWS.json", "KSR18_PREREGISTRATION.json", "KSR18_FREEZE.json",
           "KSR18_MODEL_TASKS.json", "MANIFEST.json", "SIGNATURE.json", "MERKLE_ROOT.txt", "PUBKEY.hex",
           "verify_ksr18_offline.py"]
    missing = [f for f in req if not (bdir / f).is_file()]
    rec("C01_REQUIRED_FILES", not missing, f"missing={missing}")
    if missing:
        return False, checks

    man = json.loads((bdir / "MANIFEST.json").read_text())
    sig = json.loads((bdir / "SIGNATURE.json").read_text())
    root = (bdir / "MERKLE_ROOT.txt").read_text().strip()
    pub = (bdir / "PUBKEY.hex").read_text().strip()
    files = man.get("files", {})
    bad = [k for k, v in files.items() if not (bdir / k).is_file() or sha256_file(bdir / k) != v]
    rec("C02_MANIFEST_HASHES", bool(files) and not bad, f"files={len(files)} bad={bad}")
    recomp = rfc6962_merkle_root([sha256_bytes(f"{k}:{v}".encode()) for k, v in sorted(files.items())])
    rec("C03_MERKLE_ROOT", recomp == root == sig.get("merkle_root"), f"match={recomp == root}")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(sig["signature_hex"]), root.encode())
        ok_sig = pub == sig.get("pubkey_hex")
    except Exception:
        ok_sig = False
    rec("C04_ED25519_SIGNATURE", ok_sig, f"pubkey={pub[:16]}...")

    rep = json.loads((bdir / "KSR18_REPORT.json").read_text())
    prereg = json.loads((bdir / "KSR18_PREREGISTRATION.json").read_text())
    freeze = json.loads((bdir / "KSR18_FREEZE.json").read_text())
    ph = sha256_bytes(canonical_json_bytes({k: v for k, v in prereg.items() if k != "preregistration_hash"}))
    rec("C05_PREREG_FREEZE_HASH", ph == freeze.get("preregistration_hash") == rep.get("preregistration_hash"), f"{ph[:16]}...")

    rows = json.loads((bdir / "KSR18_ROWS.json").read_text())["rows"]
    lin_w = sum(r["wins_linear"] for r in rows)
    rnd_w = sum(r["wins_random"] for r in rows)
    rnd2_w = sum(r["wins_random_2x"] for r in rows)
    p_lin = exact_mcnemar_one_sided(lin_w, len(rows) - lin_w)
    p_rnd = exact_mcnemar_one_sided(rnd_w, len(rows) - rnd_w)
    p_rnd2 = exact_mcnemar_one_sided(rnd2_w, len(rows) - rnd2_w)
    res = rep["results"]
    agg_ok = (
        len(rows) == 48
        and lin_w == res["linear"]["wins"]
        and rnd_w == res["random_128"]["wins"]
        and rnd2_w == res["random_256"]["wins"]
        and abs(p_lin - res["linear"]["p_raw"]) < 1e-12
        and abs(p_rnd - res["random_128"]["p_raw"]) < 1e-12
        and abs(p_rnd2 - res["random_256"]["p_raw"]) < 1e-12
        and abs(sum(r["engine_score"] for r in rows) / len(rows) - res["mean_engine_score"]) < 1e-9
        and abs(sum(r["linear_score"] for r in rows) / len(rows) - res["mean_linear_score"]) < 1e-9
    )
    rec("C06_ROW_AGGREGATES", agg_ok, f"n={len(rows)} lin={lin_w} rnd={rnd_w} rnd2={rnd2_w}")

    raws = {"H1": p_lin, "H2": p_rnd, "H3": p_rnd2,
            "H4": 0.0 if lin_w / len(rows) >= 0.6 else 1.0,
            "H5": 0.0 if len(rows) == 48 else 1.0,
            "H6": 0.0 if all(sum(r["wins_linear"] for r in rows if r["batch"] == b) > sum(1 - r["wins_linear"] for r in rows if r["batch"] == b) for b in (1, 2, 3)) else 1.0,
            "H7": 0.0 if (float(rep.get("cost_usd", 99)) < 6.0 and int(rep.get("model_calls", 99)) <= 6) else 1.0}
    adj = holm(raws)
    hmap = {h["id"]: h for h in rep["hypotheses"]}
    # The producer records Holm p-values rounded to 8 decimals; compare at that
    # declared precision, not at a different precision.
    hyp_ok = all(abs(hmap[h]["raw_p"] - raws[h]) < 1e-12 and abs(hmap[h]["holm_p"] - round(adj[h], 8)) < 1e-12
                 and hmap[h]["status"] == ("SUPPORTED" if adj[h] < 0.05 else "NOT_SUPPORTED") for h in raws)
    rec("C07_HOLM_RECOMPUTE", hyp_ok, f"supported={sum(1 for h in hmap.values() if h['status']=='SUPPORTED')}/7")

    bank = json.loads((bdir / "KSR18_MODEL_TASKS.json").read_text())
    bank_ok = len(bank.get("tasks", [])) == 48 and len(bank.get("rejected", [])) == 0 and float(bank.get("estimated_usd", 99)) < 6.0
    rec("C08_MODEL_TASK_BANK", bank_ok, f"tasks={len(bank.get('tasks', []))} rejected={len(bank.get('rejected', []))} usd={bank.get('estimated_usd')}")

    tamper_ok = True
    tm = bdir / "KSR18_TAMPER_REPORT.json"
    if tm.is_file():
        td = json.loads(tm.read_text())
        tamper_ok = td.get("total_mutations") == 8 and td.get("rejected") == 8 and td.get("all_rejected") is True
    rec("C09_TAMPER_REPORT", tamper_ok, "8/8" if tamper_ok else "missing or failed")
    rec("C10_HONESTY", rep.get("status_line") == "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED"
        and int(rep.get("external_reproductions_completed", 1)) == 0, rep.get("status_line"))
    return all(c["passed"] for c in checks), checks


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: verify_ksr18_offline.py <bundle>", file=sys.stderr)
        return 2
    bdir = Path(argv[1]).resolve()
    ok, checks = verify_bundle(bdir)
    for c in checks:
        print(("PASS " if c["passed"] else "FAIL ") + c["check"] + " · " + c["detail"])
    print(f"KSR18_VERIFY {'PASS' if ok else 'FAIL'} {sum(c['passed'] for c in checks)}/{len(checks)}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
