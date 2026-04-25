# qr-test-plan

A toolsuite for writing and maintaining manual test plans driven by
ASCII-art QR codes. A tester views the plan in a text editor on one
machine and scans the embedded QRs from a second machine's webcam
(typically a simulator running the device under test). Outcomes are
marked inline with checkbox state.

Extracted from the Kern Bitcoin signing-device firmware project as
its descriptor-rework testing matured.

## Data model

- **Fixture** — a labeled wrapper over fixed metadata (type +
  encoding + payload source). Rendered to an ASCII half-block QR by
  `scripts/gen-qr.py`. Lives in `test-fixtures/manifest.yaml` (+
  `test-fixtures/raw/*.bin` for binary payloads like PSBTs).
  Reusable across steps and scenarios.

- **Step** — a single testable unit inside a scenario: a title,
  short context, optional input/output bullet list, embedded QR(s)
  of referenced fixtures, and an outcome checklist (`[ ]` / `[x]` /
  `[!]` / `[~]`).

- **Scenario** — an ordered list of steps that always starts from a
  fresh-initialized device. A plan file contains multiple scenarios
  as `## Scenario N:` blocks; each is independently runnable.

## Plan ↔ fixture data model

### What's hand-authored in the plan

- The scenario/step hierarchy: `## Scenario N: <name>` and
  `### Step N.M: <title>`
- Per-scenario preamble prose (between a `## Scenario` heading and
  its first `### Step`)
- Per-step context prose (between a `### Step` heading and the
  first `#### QR:` marker)
- Input/output/fee bullet lists
- Outcome checklist after the QR block: `[ ]` / `[x]` / `[!]` / `[~]`,
  including all checkbox state — never overwritten by regen

### What's regenerated from fixtures

For every `#### QR: \`<label>\`` heading in the plan, `/qrtest regen`
takes the slice between that heading and the next heading at the
same or shallower depth, and replaces it entirely with
`gen-qr.py <label>`'s output:

- `**Payload:** …` preview line (e.g. `Base64 PSBT · 187 bytes raw → 252 chars base64`)
- `> note` line (from the manifest entry's `note:` field)
- The fenced ASCII QR block — single-frame for ≤ 240 B payloads, or
  `##### frame N/M` blocks for multi-frame BBQr (see threshold
  section below)

Nothing else in the plan is touched. Hand-authored prose around the
QR block, and especially `[ ]` / `[x]` / `[!]` / `[~]` state, are
preserved byte-for-byte across runs.

### How fixtures are referenced

One marker, one syntax:

    #### QR: `<label>`

`<label>` must match an entry in `test-fixtures/manifest.yaml`. A
step may include zero or more `#### QR:` markers — pure-observation
steps reference no fixtures; multi-scan steps include several.

### Annotated example

    ### Step 4.1: psbt_A — BIP84 account 3 → sign     ← hand-authored

    - `in ` — 100 000 sats, **owned** at `m/84'/0'/3'/0/12`   ← hand-authored
    - `out` —  99 000 sats, external                         ← hand-authored
    - `fee` —   1 000 sats                                   ← hand-authored

    #### QR: `psbt_A_bip84_acct3`                            ← marker (hand-authored)

    **Payload:** `Base64 PSBT · 187 bytes raw → 252 chars base64`  ┐
    > Input m/84'/0'/3'/0/12 — sign (account 3, not 0).            │  regen-managed
                                                                   │  (this whole
    ```text                                                        │   slice is
    █████████ … █████████                                          │   replaced on
    ██ ▄▄▄▄▄ █ … █ ▄▄▄▄▄ ██                                       │   every /qrtest
    …                                                              │   regen)
    ▀▀▀▀▀▀▀▀▀ … ▀▀▀▀▀▀▀▀▀                                         │
    ```                                                            ┘

    - [x] review screen matches the table above              ← hand-authored, state preserved
    - [x] confirm → **1 signature added**                    ← hand-authored, state preserved

## Layout

```
qr-test-plan/
├── .claude/commands/qrtest.md    — Claude slash-command dispatcher
├── scripts/
│   ├── gen-qr.py                 — render fixture → ASCII QR (stdout)
│   ├── gen-test-psbts.py         — build PSBT fixtures (embit-based)
│   ├── diag-sim-ssh-x.sh         — SSH X11 forwarding diag helper
│   ├── requirements.txt          — Python deps (qrcode, pyyaml,
│   │                               embit, bip-utils)
│   └── lib/
│       ├── qr_ascii.py           — half-block ASCII QR renderer
│       └── bbqr_encode.py        — BBQr base32 protocol encoder
├── test-fixtures/
│   ├── manifest.yaml             — fixture registry
│   ├── REFERENCES.md             — reference addresses / paths / xpubs
│   └── raw/*.bin                 — binary payloads
└── plans/TESTING_PLAN.md      — the plan itself
```

`test-fixtures/` and `plans/TESTING_PLAN.md` are seeded with Kern's
descriptor-rework test material as a working example. Use them as-is
for inspection, or clear them and run `/qrtest init` to start fresh.

## Two ways to use

### 1. Claude skill

Install the dispatcher command either user-globally or per-project:

```
# user-global
ln -s $(realpath .claude/commands/qrtest.md) ~/.claude/commands/qrtest.md

# or in a host project
cp .claude/commands/qrtest.md <host-project>/.claude/commands/
```

Then from any project root:

```
/qrtest init
/qrtest fixture add psbt_foo
/qrtest scenario add "Bootstrap + signing"
/qrtest step add "Bootstrap + signing" "Scan mnemonic" mnemonic_boot
/qrtest regen
```

See `.claude/commands/qrtest.md` for the full dispatch reference.

### 2. Standalone scripts

Skip the skill and call the Python tools directly:

```
python3 -m venv scripts/.venv
scripts/.venv/bin/pip install -r scripts/requirements.txt

# render a fixture's QR to stdout
scripts/.venv/bin/python3 scripts/gen-qr.py psbt_A_bip84_acct3

# list every fixture
scripts/.venv/bin/python3 scripts/gen-qr.py --list

# dump every fixture (for a full regen)
scripts/.venv/bin/python3 scripts/gen-qr.py --all
```

## Single-QR vs. BBQr threshold

Each fixture is rendered either as **one base64 QR** or as a
**multi-frame BBQr** depending on its raw payload size. The cutover
is a single constant in `scripts/lib/bbqr_encode.py`:

```python
MAX_SINGLE_QR_RAW_BYTES = 240
```

- Payloads ≤ 240 B → one base64 QR.
- Payloads > 240 B → BBQr split into frames whose per-chunk raw size
  also stays ≤ 240 B (so each frame's rendered QR fits at roughly
  the same screen width as a single-QR fixture).

`recommend_single_vs_multi()` and the default `max_chunk_bytes` of
`encode()` both reference this constant — change one number and
`gen-qr.py` (and therefore `/qrtest regen`) re-routes every
fixture on the next render.

The 240-byte default was tuned empirically against an ASCII
half-block QR rendered at typical text-editor zoom levels, scanned
by a simulator webcam. Adjust if your reading setup differs.

## Hard rules the skill follows

- Never hand-edit a QR text block — always regenerate via `gen-qr.py`.
- Never overwrite `[x]` / `[!]` / `[~]` checkbox state when editing a
  scenario or step.
- Never touch files outside `test-fixtures/`, `scripts/`, or
  `plans/` unless the user explicitly asks.

## Roadmap (not yet implemented)

- `/qrtest report` — summarize pass/fail counts from checkbox state.
- `/qrtest run` — guided walkthrough: read each step aloud, prompt
  for outcome, tick checkboxes.
- Generic plan templates beyond Bitcoin-signing use cases.
- pip package + `qrtest` CLI entry point.
