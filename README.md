# PQSB Litecoin Explorer

A Litecoin port of Espresso Systems' [PQSB Explorer](https://quantum.espressosys.com/)
(`quantum.espressosys.com`, source: [EspressoSystems/PQSB](https://github.com/EspressoSystems/PQSB)).
Static page + one data file, no server, no build step: `index.html` reads only
`index.json` from its own folder. Litecoin colours, Ł logo, litecoinspace.org
links, litoshis/LTC units.

Live: https://nightfallenxyz.github.io/pqsb-ltc-explorer/

## What is listed

Litecoin mainnet PQSB transactions verified on Dec 5–6, 2026 (4 entries, 2 locks):

| block | tx | kind | level |
|---|---|---|---|
| 3224866 | `7e603d87…b1bd0` | Funding | 80 |
| 3224872 | `9c0df888…f76c` | Spend | 80, forgery 2^-80.09 |
| 3224950 | `425d36f5…e00c` | Funding | — (see below) |
| 3224955 | `06b72103…0cf1` | Spend | — (see below), forgery 2^-56.09 |

The first pair is the PC/web level-80 proof: 0.1 LTC in, 0.09998 LTC back.
The second pair is the first real-phone iOS send: 0.03085467 LTC in, 0.03 LTC
out + 0.00083467 LTC change.

**The iOS pair is NOT level 80, and the explorer shows it honestly as such.**
Its lock's D is `[59, 59, 59, 59, 59, 59, 59, 59, 59]`, which the port's
classifier lists as level `None` with forgery bound 2^-56.09. Cause:
`wallet/ios/PQSBCore/pqsb_wallet.c` defines
`LIMITS80 = {59, 59, 59, 59, 59, 59, 59, 59, 59}` — the test setting in the
Python port (`PinLock.generate(..., test=True)` puts every position at 59) —
instead of the level-80 `[56, 59, 59, 59, 59, 59, 59, 59, 59]`. The PC/web
wallet uses `--level 80` and is correct. Every iOS vault generated with that
constant has the same weaker bound until it is fixed.

Coverage: this index was built from the verified transactions above, not from
a full scan of every block from 3224866 to the tip. A full rescan is pending.

## Checks

Each spend was verified with the Litecoin port's own code
(`~/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app`, `qsb2/scan.py`):
layout classification, script-hash (SHA256 of the witness script = P2WSH
program), relay limits, script model (`model.py`, accepted), script rebuilt
byte-for-byte from its commitments and key, pin arrangements (120, cutoff 120),
and T lengths against D. All pass for both spends.

`consensus` is `null` for both: the port's standalone consensus verifier was
never built (no Rust toolchain, no `liblitecoinconsensus` in Litecoin Core
0.21.4 — see `PORT_NOTES.md` in the port). Both spends are confirmed in
Litecoin blocks, which is the network's own consensus acceptance.

## Honest framing

Quantum-resistant, PQSB level 80 (where the level is 80) — not uncrackable,
not audited, not ECDSA-free. The script still uses CHECKSIG as its
introspection mechanism, and the witness ends with a normal ECDSA signature.
Experimental: do not fund with coins you cannot afford to lose.

## Updating the index

Rebuild from the verified transactions (re-checks every tx against
litecoinspace.org and re-runs the model verifier):

```sh
python3 build_index.py
```

Or run the full scanner from the Litecoin port (slow: it reads every block
from 3224866 via litecoinspace, ~10–20 min):

```sh
cd ~/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app
python3 -m qsb2 scan --source esplora --from 3224866 \
  --index /path/to/pqsb-ltc-explorer/index.json --chain main
```

Then commit and push; GitHub Pages serves the new `index.json` within minutes.
