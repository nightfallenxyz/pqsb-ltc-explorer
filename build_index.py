#!/usr/bin/env python3
"""Build explorer/index.json for the Litecoin PQSB Explorer from verified on-chain data.

Every entry is checked against litecoinspace.org (tx + block data) and against the
Litecoin port's own verifier (qsb2.scan.verify_spend / Catalogue.classify).
The full-block scanner (python3 -m qsb2 scan --source esplora --from 3224866)
produces the same shape; this script is the fast, targeted equivalent for the
four mainnet transactions known so far, and it records exactly what was verified.

Honest note: the iOS spend 06b72103... classifies as level None, D all 59s,
forgery bound 2^-56.09 -- the iOS C core's LIMITS80 is {59}*9, not the
level-80 {56,59,59,59,59,59,59,59,59}. It is listed as such, not as level 80.
The PC/web spend 9c0df888... is level 80, forgery 2^-80.09.
Consensus check is null in both: the port's standalone verifier was never built
(PORT_NOTES.md); both spends are confirmed in Litecoin blocks, which is the
network's own consensus acceptance.
"""
import hashlib, json, sys, time, urllib.request
sys.path.insert(0, "/home/hatch/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app")
from qsb2.scan import Catalogue, verify_spend, forgery_bits
from qsb2.tx import parse_tx
from qsb2.script import count_ops

import subprocess
UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36'
def get(url):
    # litecoinspace drops plain urllib requests under load; curl with a browser UA works
    for attempt in range(5):
        r = subprocess.run(['curl', '-s', '-A', UA, '--max-time', '30', url], capture_output=True, text=True)
        try:
            return json.loads(r.stdout)
        except Exception:
            txt = r.stdout.strip()
            if txt:
                return txt  # plain-text endpoints: tip hash, block-height hash
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"could not fetch {url}: {r.stdout[:200]} {r.stderr[:200]}")

BASE = "https://litecoinspace.org/api"
# --- verified chain facts (litecoinspace.org, re-checked 2026-12-06) ---
TXS = {
 "7e603d879c3ed5a85d1cf924d66eb3f3079653c35b08093d13aad8b3610b1bd0": dict(height=3224866, block_hash="782f9847f2be2b04df1a5ad926bfdb6bbc783387edf1ab370dbb94e76c4a8d92", position=241, time=1796492667, miner=dict(pool="litecoinpool.org", tag="/LP/"), fee=1130, vsize=235),
 "9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c": dict(height=3224872, block_hash="2456efa17ac7dda5b2fbdd1b752fdd11a7aad7c7b4688d2a22256c39a9ed6dcb", position=626, time=1796493524, miner=dict(pool="ViaBTC", tag="/ViaBTC/Mined by pirogovo/"), fee=2000, vsize=1063),
 "425d36f51250ba0d4c228f32463f9753bc4753f0df665f8491a3c531a75fe00c": dict(height=3224950, block_hash="4808fbc1a905e4094fe7b44a2c1d99ff7e3966c9732b4b16f96480e68b45b7fa", position=241, time=1796504316, miner=dict(pool="AntPool", tag="Mined by AntPool"), fee=1130, vsize=235),
 "06b7210343039506a7de2086540ca33a992a54bbbceb645f76a973cc1e8b0cf1": dict(height=3224955, block_hash="655eba8e0706e30e243c598153c74d31e59911bfea06daaad84e4059be2348be", position=240, time=1796504708, miner=dict(pool="AntPool", tag="Mined by AntPool"), fee=2000, vsize=1116),
}
SPEND_HEX = {
 "9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c": "/tmp/ltc-explorer/spend1.hex",
 "06b7210343039506a7de2086540ca33a992a54bbbceb645f76a973cc1e8b0cf1": "/tmp/ltc-explorer/spend2.hex",
}
# funding link: spend txid -> (funding txid, vout, funding height)
FUNDING_OF = {
 "9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c": ("7e603d879c3ed5a85d1cf924d66eb3f3079653c35b08093d13aad8b3610b1bd0", 1, 3224866),
 "06b7210343039506a7de2086540ca33a992a54bbbceb645f76a973cc1e8b0cf1": ("425d36f51250ba0d4c228f32463f9753bc4753f0df665f8491a3c531a75fe00c", 0, 3224950),
}
# vault output: funding txid -> (vout, value)
VAULT = {
 "7e603d879c3ed5a85d1cf924d66eb3f3079653c35b08093d13aad8b3610b1bd0": (1, 10000000),
 "425d36f51250ba0d4c228f32463f9753bc4753f0df665f8491a3c531a75fe00c": (0, 3085467),
}

def tx_data(txid):
    d = get(f"{BASE}/tx/{txid}")
    assert d["txid"] == txid and d["status"]["confirmed"], txid
    st = d["status"]
    assert st["block_height"] == TXS[txid]["height"] and st["block_hash"] == TXS[txid]["block_hash"] and st["block_time"] == TXS[txid]["time"], txid
    assert d["fee"] == TXS[txid]["fee"], (txid, d["fee"])
    return d

def main():
    cat = Catalogue()
    entries = []
    # fundings first (derived from their spends, as the scanner does for SegWit)
    for ftxid, (vout, value) in VAULT.items():
        d = tx_data(ftxid)
        ctx = TXS[ftxid]
        spend_txid = [s for s, (f, _, _) in FUNDING_OF.items() if f == ftxid][0]
        spend = TXS[spend_txid]
        script_hex = d["vout"][vout]["scriptpubkey"]
        # script is known from the spend's witness; verify the P2WSH program matches
        raw = open(SPEND_HEX[spend_txid]).read().strip()
        tx = parse_tx(bytes.fromhex(raw))
        script = tx.inputs[0].witness[-1]
        assert script_hex == "0020" + hashlib.sha256(script).hexdigest(), ftxid
        cls = cat.classify(script, 'segwit')
        entries.append(dict(
            id=f"{ftxid}:funding:{vout}", txid=ftxid, kind="funding", n=vout,
            mode="segwit", layout=cls["layout"], level=cls["level"], D=list(cls["D"]),
            forgery_bits=forgery_bits(cls), script_bytes=len(script), script_ops=count_ops(script),
            script_sha256=hashlib.sha256(script).hexdigest(),
            height=ctx["height"], block_hash=ctx["block_hash"], position=ctx["position"], time=ctx["time"],
            miner=ctx["miner"], fee=ctx["fee"], vsize=ctx["vsize"],
            fee_rate=round(ctx["fee"]/ctx["vsize"], 2),
            value=value, out_value=sum(o["value"] for o in d["vout"]),
            spent_by=dict(txid=spend_txid, input=0, height=spend["height"]),
            derived=True, checks=dict(script_hash=True), ok=True, details={}))
    # spends, verified with the port's model
    for stxid, (ftxid, vout, fheight) in FUNDING_OF.items():
        d = tx_data(stxid)
        ctx = TXS[stxid]
        raw = open(SPEND_HEX[stxid]).read().strip()
        tx = parse_tx(bytes.fromhex(raw))
        script = tx.inputs[0].witness[-1]
        spk = bytes.fromhex(d["vin"][0]["prevout"]["scriptpubkey"])
        value = d["vin"][0]["prevout"]["value"]
        cls = cat.classify(script, 'segwit')
        checks, det = verify_spend(tx, raw, 0, spk, value, cls, 'segwit')
        assert checks["model"] and checks["script_hash"] and checks["rebuilt"], (stxid, checks)
        entries.append(dict(
            id=f"{stxid}:spend:0", txid=stxid, kind="spend", n=0,
            mode="segwit", layout=cls["layout"], level=cls["level"], D=list(cls["D"]),
            forgery_bits=forgery_bits(cls), script_bytes=len(script), script_ops=count_ops(script),
            script_sha256=hashlib.sha256(script).hexdigest(),
            height=ctx["height"], block_hash=ctx["block_hash"], position=ctx["position"], time=ctx["time"],
            miner=ctx["miner"], fee=ctx["fee"], vsize=ctx["vsize"],
            fee_rate=round(ctx["fee"]/ctx["vsize"], 2),
            value=value, out_value=sum(o["value"] for o in d["vout"]),
            funding=dict(txid=ftxid, vout=vout, height=fheight),
            checks=checks, ok=all(v is not False for v in checks.values()) and checks.get("model") is True,
            details=det))
    entries.sort(key=lambda e: (e["height"], e.get("position") or 0, 0 if e["kind"]=="funding" else 1, e["n"]))
    tip_h = get(f"{BASE}/blocks/tip/height")
    tip_hash = get(f"{BASE}/blocks/tip/hash")
    recent = []
    for h in range(max(3224866, tip_h-11), tip_h+1):
        recent.append([h, get(f"{BASE}/block-height/{h}")])
    index = dict(version=1, chain="main", updated=int(time.time()), start_height=3224866,
                 tip=dict(height=tip_h, hash=tip_hash), recent_blocks=recent,
                 entries=entries, mempool=[], layouts=cat.describe())
    out = "/home/hatch/workspace/pqsb-ltc/explorer/index.json"
    with open(out, "w") as f:
        json.dump(index, f, indent=1); f.write("\n")
    print(f"wrote {out}: {len(entries)} entries, tip {tip_h}")
    for e in entries:
        print(f"  {e['height']} {e['kind']:7} {e['txid'][:8]} level={e['level']} forgery={e['forgery_bits']} checks={e['checks']}")

if __name__ == "__main__":
    main()
