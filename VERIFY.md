# VERIFY.md

Check, from a fresh clone and with no prior knowledge of this project, that this
repository is what it claims: the test suite passes against the pinned engine,
the committed evidence pack replays offline, its ledger tip is signed by a
trusted root and matches an independent out-of-band copy, and any tampering is
caught.

Budget: under 15 minutes. The commands themselves run in well under a minute;
the rest is reading.

## 0. Prerequisites

- `git`, Python 3.11 or newer, and `ssh-keygen` (OpenSSH), all on your PATH.
- Internet access for step 2 (the one runtime dependency installs from GitHub).

## 1. Clone this repo and the anchor repo, side by side

The pack's tip is witnessed in a separate, append-only repository, so clone both
into the same parent directory:

```
git clone https://github.com/Jiten76/sakshi.git
git clone https://github.com/Jiten76/evidence-anchors.git
cd sakshi
```

## 2. Install into a fresh virtual environment

This installs the one runtime dependency, yukti, from the exact commit this repo
pins (a commit hash, not a movable tag), plus the test tools.

```
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Expected: the final line names yukti at the pinned release version.

```
Successfully installed ... yukti-0.7.1 ...
```

## 3. Run the test suite

```
.venv/bin/pytest -q
```

Expected:

```
283 passed in ...s
```

## 4. Replay the committed live-engine evidence pack

The pack in `tests/data/live_engine_pack` was produced against the pinned engine.
Replaying rebuilds the engine in process (offline, no network, no key) and
re-judges every action from the committed bytes.

```
.venv/bin/python -c "from sakshi.evidence import replay; print(replay('tests/data/live_engine_pack'))"
```

Expected:

```
ReplayResult(ok=True, problems=[], attestation=[])
```

`ok=True` means the hash chain re-derives and every recorded verdict reproduces.
`attestation=[]` means the pack carries an anchor file that names this ledger's tip.
It does not mean the signature is good; step 5 checks that.

## 5. Verify the anchor against the pinned trust root

This confirms the pack's recomputed tip is the one the owner signed, using the
trust root carried by the separate anchor repo you cloned in step 1.

```
.venv/bin/python -c "from sakshi.evidence import verify_anchor; from pathlib import Path; print(verify_anchor('tests/data/live_engine_pack', allowed_signers=Path('../evidence-anchors/allowed_signers')))"
```

Expected:

```
('verified', [])
```

The trust root is the single key fingerprinted
`SHA256:H7P0E5VGLTFE3/1sLrzFUiwXZ0q9FZ6Jyklpz0+xv3E`. Confirm that fingerprint
with `ssh-keygen -lf ../evidence-anchors/allowed_signers`.

## 6. Cross-check the in-pack anchor against the public out-of-band copy

The same signed tip is published independently in the anchor repo. Confirm the
in-pack anchor and the public copy agree:

```
python3 -c "import json; a=json.load(open('tests/data/live_engine_pack/TIP_ANCHOR.json')); b=json.load(open('../evidence-anchors/anchors/live-engine-notes-run-yukti-0.7.1-in-run.json')); print('tip match:', a['tip']==b['tip']); print('signature match:', a['signature']==b['signature'])"
```

Expected:

```
tip match: True
signature match: True
```

## 7. Confirm tampering is caught

Any edit to the committed bytes must break the chain. Copy the pack, change one
value, and replay the copy:

```
cp -R tests/data/live_engine_pack /tmp/tampered_pack
python3 -c "p='/tmp/tampered_pack/ledger.jsonl'; s=open(p).read(); open(p,'w').write(s.replace('notes.app.internal','notes.app.evilxx',1))"
.venv/bin/python -c "from sakshi.evidence import replay; ok,problems,att=replay('/tmp/tampered_pack'); print(ok, problems[0] if problems else '')"
```

Expected: the edited copy fails.

```
False line 1: entry hash mismatch (edited line?)
```

## Done

If steps 3 through 7 matched, you have confirmed, independently and offline:
the suite passes against the pinned engine, the committed pack replays and
re-judges, its tip is signed by the trusted root and equals the public
out-of-band copy, and tampering is detected.
