# qrtest — QR-driven test plan builder

Dispatcher command for building and maintaining QR-driven manual test
plans — the tester scans ASCII QRs into a simulator or hardware and
ticks outcome checkboxes in markdown. Backed by the Python generators
in `scripts/` (gen-qr.py, gen-test-psbts.py) and the BBQr + ASCII
half-block libs in `scripts/lib/`.

## Data model

- **Fixture** — a labeled wrapper over fixed metadata (type +
  encoding + payload source). Lives in `test-fixtures/manifest.yaml`
  (+ `raw/*.bin` for binary types). Reusable across steps and
  scenarios. Deterministic — re-rendering from manifest always
  produces the same QR bytes.
- **Step** — a §4.7-style testable unit: title, prose/context,
  optional input/output bullet list, embedded QR(s) of 0..N
  referenced fixtures, and an outcome checklist. Lives inside a
  scenario as a `### Step N.M: <title>` block.
- **Scenario** — an ordered list of steps that always starts from a
  fresh-initialized device (no carry-over state from prior
  scenarios). A plan contains multiple scenarios as top-level
  `## Scenario <N>: <name>` headings; each is independently
  runnable and self-contained.

## Plan file

`.cm/spec/TESTING_PLAN.md` — one file per project, contains all
scenarios as `## Scenario N:` blocks. Checkbox legend:

- `[ ]` — not run yet
- `[x]` — passed
- `[!]` — failing (attach notes)
- `[~]` — blocked / skipped

## Dispatch

Parse `$ARGUMENTS` as `<subcommand> [args...]`.

- Empty, `help`, `-h`, or `--help` → print the usage block below,
  then append a dynamic **"Scenarios in current plan"** section
  built by scanning `.cm/spec/TESTING_PLAN.md` for `## Scenario N:
  <name>` headings (one line per scenario: number, name, and step
  count). If the plan doesn't exist, note that and suggest
  `/qrtest init`. Stop.
- Unknown subcommand → print usage + dynamic scenario list, stop.
- `<subcommand> -h` or `<subcommand> --help` → print that
  subcommand's section below, stop.
- Otherwise, route to the matching "Subcommand:" section below.

```
qrtest — build and maintain QR-driven manual test plans.

Usage:
  /qrtest <subcommand> [args...]
  /qrtest [-h | --help | help]      show this help

Subcommands:
  init                             bootstrap test-fixtures/ + .cm/spec/
                                   in the current project

  fixture add    <label>           interactively add a fixture to
                                   manifest.yaml
  fixture edit   <label>           rename / change encoding / repoint
                                   source
  fixture rm     <label>           delete a fixture (warn on scenario refs)
  fixture list                     dump labels + type + size

  scenario add    <name>           new `## Scenario N: <name>` block +
                                   empty Step 1
  scenario list                    list all scenarios + step counts
  scenario show   <name>           print the scenario's step titles +
                                   per-step outcome summary
                                   ([ ]/[x]/[!]/[~] counts)
  scenario rename <old> <new>      rename a scenario heading
  scenario rm     <name>           delete a scenario (and all its steps)

  step add   <scenario> <title> [fixture_label...]
                                   scaffold `### Step N.M: <title>` with
                                   context + bullet slot + `#### QR:` per
                                   fixture + empty `[ ]` outcome checklist
  step list  <scenario>            list steps of a scenario (title + outcome summary)
  step show  <scenario>/<step>     print one step's full body (context,
                                   bullets, QR refs, outcomes)
  step edit  <scenario>/<step>     add/remove checkboxes, reword context
                                   (never touches [x]/[!]/[~] state)
  step rm    <scenario>/<step>     delete a step

  regen                            re-render every `#### QR: <label>`
                                   block via gen-qr.py; preserves
                                   surrounding prose + checkbox state
                                   byte-for-byte

Run `/qrtest <subcommand> --help` for details on a specific subcommand.
```

After the static block above, append a dynamic listing parsed from
the current project's plan (if `.cm/spec/TESTING_PLAN.md` exists):

```
Scenarios in current plan (.cm/spec/TESTING_PLAN.md):
  1. Bootstrap + singlesig signing        (4 steps, 3 pass, 1 pending)
  2. Multisig happy path                  (3 steps, all pending)
  3. Attacker UTXO swap → harness         (1 step, pending)

Total: 3 scenarios, 8 steps.
Run `/qrtest scenario show <N>` or `/qrtest scenario show <name>` to
drill in.
```

The listing is built by:
1. Scan `## Scenario <N>: <name>` headings.
2. For each scenario, count `### Step N.M:` subheadings.
3. Count checkbox states across all steps in the scenario:
   `[ ]` → pending, `[x]` → pass, `[!]` → fail, `[~]` → blocked.
4. Format one line per scenario. Truncate long names to fit.

---

## Subcommand: init

Bootstrap a qr-test-plan workspace in the current project.

1. Check preconditions:
   - If `test-fixtures/manifest.yaml` or `.cm/spec/TESTING_PLAN.md`
     already exist, print them and ask before overwriting.
   - Confirm Python venv exists at `scripts/.venv`, or prompt the
     user to run `python3 -m venv scripts/.venv && scripts/.venv/bin/pip install -r scripts/requirements.txt`.

2. Scaffold the directory tree (create only what's missing):

   ```
   test-fixtures/
   ├── .gitignore           # raw/*.bin? kept; .venv/ excluded
   ├── manifest.yaml        # empty `fixtures: []`
   └── raw/                 # empty dir for binary payloads

   .cm/spec/
   └── TESTING_PLAN.md      # skeleton (see below)
   ```

3. `TESTING_PLAN.md` skeleton:

   ```markdown
   # <project> Test Plan

   > Each `## Scenario N:` is a self-contained test flow from a
   > fresh-initialized device. Each `### Step N.M:` inside is a
   > testable unit: context → bullet list → QR(s) → outcome list.

   Checkbox legend: `[ ]` not run · `[x]` pass · `[!]` fail · `[~]` blocked

   ## Scenario 1: <name>

   [Context prose]

   ### Step 1.1: <title>

   [Context]
   - [ ] first outcome
   ```

4. Print "workspace ready; add fixtures with `/qrtest fixture add`".

---

## Subcommand: fixture

Sub-dispatch on second arg: `add` / `edit` / `rm` / `list`.

### fixture add `<label>`

Prompt for:
- **type**: `plain` / `compact_seedqr` / `psbt`
- For `plain`: payload string (inline in manifest)
- For `compact_seedqr`: 16- or 32-byte entropy hex
- For `psbt`: BIP32 derivation info → drives
  `scripts/.venv/bin/python3 scripts/gen-test-psbts.py` to produce
  `test-fixtures/raw/<label>.bin`; manifest entry points to that
  file via `from_file: test-fixtures/raw/<label>.bin`.
- **encoding**: default `auto` (≤240 B → single base64 QR; >240 B
  → multi-frame BBQr). User can override: `base64` / `bbqr` / `binary`.
- **note**: one-line free-form description.

Append the entry to `test-fixtures/manifest.yaml` under `fixtures:`.
Preserve existing entries verbatim — load the YAML, insert, dump.

Render a preview via `gen-qr.py <label>` and show the first frame so
the user can confirm before any plan gets regenerated.

### fixture edit `<label>`

Operate on a single manifest entry:
- rename: update label, scan `.cm/spec/TESTING_PLAN.md` for
  `#### QR: \`<old>\`` markers and update them.
- change encoding: update the `encoding:` field; regenerate QR
  blocks that reference this label (same as `regen` but scoped).
- repoint source: update `from_file` or `payload`; regenerate QR.

### fixture rm `<label>`

1. Grep `.cm/spec/TESTING_PLAN.md` for `#### QR: \`<label>\``.
2. If any scenario/step references it, list them and ask for
   confirmation.
3. Remove the manifest entry and delete `raw/<label>.bin` if
   present. Do NOT auto-delete the referencing steps — the user
   decides.

### fixture list

Load manifest, print a table: `label | type | encoding | size | note`.

---

## Subcommand: scenario

Sub-dispatch on second arg: `add` / `rename` / `rm`.

### scenario add `<name>`

Find the highest `## Scenario <N>:` in `TESTING_PLAN.md`, compute
`N+1`. Append a new block at the end of the file:

```markdown

## Scenario <N+1>: <name>

[Fresh-boot preamble — describe the device state this scenario
starts from and what it validates overall.]

### Step <N+1>.1: Fresh boot

[Context]

- [ ] device shows PIN entry
- [ ] set PIN → confirm
```

### scenario list

Scan `.cm/spec/TESTING_PLAN.md` for `## Scenario <N>: <name>` headings.
Print one line per scenario: number, name, step count, outcome summary
(counts of `[ ]` / `[x]` / `[!]` / `[~]` across the scenario's steps).

### scenario show `<name|number>`

Locate by number or case-insensitive substring on the name. Print the
scenario header + preamble prose, then per step: the title, a one-line
outcome summary, and the fixture labels referenced (parsed from each
inner `#### QR:` marker). Omit rendered QR blocks and step prose
bodies — use `step show` for the full body.

### scenario rename `<old>` `<new>`

Rewrite the `## Scenario <N>: <old>` heading in-place.

### scenario rm `<name>`

Delete the `## Scenario <N>: <name>` heading and everything up to
the next `## Scenario` (or end of file). Warn about the fixtures
referenced by its steps before deleting.

---

## Subcommand: step

Sub-dispatch on second arg: `add` / `list` / `show` / `edit` / `rm`.

### step list `<scenario>`

Locate the scenario (by number or substring on name). For each
`### Step N.M: <title>` inside it, print: step number, title,
one-line outcome summary, and fixture labels referenced.

### step show `<scenario>/<step>`

Locate the scenario, then the step inside it (`<step>` may be `N.M`
or a substring of the title). Print the step's full body verbatim:
title, context prose, input/output bullets, the rendered QR block(s),
and the outcome checklist with current state.

### step add `<scenario>` `<title>` `[fixture_label...]`

1. Locate the `## Scenario <N>: <scenario>` block.
2. Find the highest `### Step <N>.<M>:` inside it → new step is
   `<N>.<M+1>`.
3. Scaffold at the end of the scenario (before the next `## Scenario`
   or EOF):

   ```markdown

   ### Step <N>.<M+1>: <title>

   [Context — 1-2 sentences describing what this step validates.]

   [Optional: input/output bullet list, e.g.:]
   - `in ` — 100 000 sats, **owned** at `m/84'/0'/0'/0/0`
   - `out` —  99 000 sats, external
   - `fee` —   1 000 sats

   #### QR: `<fixture_label_1>`

   #### QR: `<fixture_label_2>`
   (one marker per referenced fixture; omit if none)

   - [ ] first outcome
   ```

4. Immediately call `regen` on the touched step to fill the QR
   blocks.

### step edit `<scenario>/<step>`

Show the current step, prompt for the change (add/remove a
checkbox, reword context, add/remove a fixture ref). Apply
edits — **never overwrite** existing `[x]` / `[!]` / `[~]` state.

If a new fixture ref is added, call `regen` for just that step's
markers.

### step rm `<scenario>/<step>`

Delete the `### Step N.M: <title>` block and everything up to the
next `### Step` (or next `## Scenario`, or EOF).

---

## Subcommand: regen

Regenerate every `#### QR: \`<label>\`` block in
`.cm/spec/TESTING_PLAN.md`.

Implementation:
1. Read the plan file.
2. For each `#### QR: \`<label>\`` heading:
   - Capture the surrounding prose + checkboxes (before/after).
   - Run `scripts/.venv/bin/python3 scripts/gen-qr.py <label>`.
   - Parse its output into the plan-block form:
     - Single-frame: replace the existing ```text …``` fence.
     - Multi-frame BBQr: replace with `##### frame N/M` +
       ```text …``` fences per frame.
   - Splice back into the plan without touching anything outside
     the `#### QR:` → next `###`/`##`/`####` boundary.
3. Write the plan back.

Preserve byte-for-byte:
- All `[ ]` / `[x]` / `[!]` / `[~]` checkbox lines.
- All prose between a step title and its first `#### QR:`.
- All prose/checkboxes after the QR block within the same step.

If the plan hasn't changed (QR render byte-identical), exit silently.

Dark-theme polarity is the default (configured in gen-qr.py /
qr_ascii.py). If the user edits their plan in a light-theme editor,
they can pass `--light-theme` to gen-qr.py — but regen uses the
default.

---

## Hard rules (apply to every subcommand)

- **Never hand-edit the content inside a `#### QR: <label>` block.**
  Always regenerate via `gen-qr.py`.
- **Never overwrite `[x]` / `[!]` / `[~]` state** when editing a
  scenario or step — only add new `[ ]` lines or edit descriptive
  prose. When in doubt, show the user the diff and ask.
- **Never touch files outside `test-fixtures/`, `scripts/`, or
  `.cm/spec/`** unless the user explicitly asks. In particular,
  don't touch `main/`, `components/`, `simulator/`, CI files, or
  the rest of the host project.
- **Prefer the Python tools over manual markdown construction.**
  For QR rendering, always call `gen-qr.py`. For PSBT fixture
  creation, always call `gen-test-psbts.py`. Don't inline their
  output generation logic.

## Prerequisites

- Python 3.10+ with a venv at `scripts/.venv`.
- `pip install -r scripts/requirements.txt` (qrcode, pyyaml,
  embit, bip-utils).
- The target project has (or `init` will create):
  - `test-fixtures/manifest.yaml`
  - `.cm/spec/TESTING_PLAN.md`
