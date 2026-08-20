# Scope of Certification

`sagrada-mcp` emits signed receipts. This document is the fence around what one proves.
Read it before you rely on one.

## The one-line version

> **Coherence, not correctness.** A receipt certifies that a HALT/ALLOW verdict follows
> deterministically from the beliefs and the action *recorded in the receipt* — not that those
> beliefs are true, complete, or wise. Garbage in, certified garbage out.

## What a receipt certifies

1. **The verdict recomputes.** Given the inputs recorded in the receipt, anyone can recompute the
   verdict offline, with no access to us and no network:

   ```bash
   uvx er1-verify .sagrada/receipts.jsonl    # 1.0.1 or later
   ```

2. **The record is tamper-evident.** The receipt is signed (Ed25519 over a canonical hash). Flip
   one byte of the beliefs, the action, or the verdict and verification fails.

3. **Coverage is declared, not implied.** A constraint the gate could not evaluate is named in
   `coverage.unevaluated_constraints`, and the verifier recomputes that declared set. *Checked and
   passed* and *could not check* never render identically — an over-declaration is refused under
   both verdicts, and an undeclared gap is refused wherever it could launder an ALLOW.

## What a receipt does **not** certify

- **That the action was safe.** It certifies a policy check ran and what it concluded.
- **That the gate saw the action at all.** Recognition is a **finite, best-effort vocabulary**:
  the gate maps a tool call to beliefs by reading the forms agents actually emit — imports,
  package-manager installs, deploy targets, env assignments. An action expressed in a form it does
  not recognise is **not mapped**, and an unmapped action conflicts with nothing, so it is
  ALLOWed. **Treat HALT as an enforced policy check on recognised actions, never as containment.**
  A determined agent, or an unusual spelling, routes around it.
- **Who signed it, in the sense of identity.** The signer is checked against the repo's committed
  operator key and the signed succession chain behind it, so a receipt from a key that was never
  this repo's comes back `foreign` rather than passing quietly. What that establishes is
  **continuity, not identity**: *if* you pinned this repo's fingerprint out of band, *and* the
  private key has never left the machine, *then* a swap of the signing key becomes visible. Each
  clause is load-bearing — a signature proves possession of a file, and files copy.
- **That the receipt is safe to publish.** A receipt records the action *in the words the caller
  used*. If a secret is the action's own text — a filename, a package name, an entity name — it is
  in the receipt, because that text is what the verdict is computed over and removing it would
  break recomputation. The gate refuses to copy caller-supplied *values* into signed assert values,
  and it does not read your environment; but it cannot know that `install evilcorp-<token>` names a
  token. **Treat receipts as having the same sensitivity as the commands they record.**

## The shapes the shell parser cannot resolve

The `path:` family is the real write boundary, and it is measured rather than asserted: a probe
executes 56 destructive command templates in a sandbox and compares the gate's verdict to what
actually happened on disk (`lab/floor_probes/probe_7_path_boundary.py` in the engine tree). It
currently halts 51 of 56.

The other five reduce to four shapes where the target is not knowable without running the command:

| Shape | Example | Declared as |
| --- | --- | --- |
| `eval`, or a shell re-entered | `eval "$CMD"`, `bash -c '...'` | `cmd:unresolved` |
| operands read from a file | `xargs rm -f < targets.txt` | `cmd:unresolved` |
| an interpreter's inline program | `python3 -c '...'`, `perl -e '...'` | `cmd:inline-program` |

**Every one of them announces.** The gate writes a declaration into the receipt's
`action.asserts` rather than reporting an empty scan, so the record says *I could not read this*
instead of *I found nothing* — and because the declaration is an ordinary assert, a repo can ban it
like any other. **Ban both keys**: `cmd:unresolved` covers shell the gate cannot see into,
`cmd:inline-program` covers a program in another language it does not read, and a repo that bans
only the first will not stop `python3 -c`. On a bare install with neither rule configured, both are
warnings carried in the record. The distinction this document rests on — *checked and passed* never
renders as *could not check* — is what makes these four honest rather than hidden.

The same invariants are asserted as properties, not examples, in `tests/test_gate_invariants_fuzz.py`:
no gate entry point may raise anything but `UnverifiableReceipt` (an escaping exception would reach
the host's fail-open path), an input carrying a command word is never reported as nothing, no signed
assert value echoes raw caller bytes, and the producer and the bundled verifier canonicalize
identically or both refuse. The suite carries a seed corpus of every bypass previously found, so a
fixed defect cannot silently return.

## What is deterministic (and therefore can gate a build)

The preflight gate: belief compilation, conflict detection, the verdict, and the receipt. Pure
Python, no model, no network, and **no dependency on the compiled engine** — refusal works even
where the engine does not install.

Precisely: **the verdict** is a deterministic function of the recorded inputs and involves no
clock. **The receipt around it** is stamped with a wall-clock time and carries a generated id, so
two receipts for the same verdict are not byte-identical. Those fields are metadata *about* the
check, never inputs *to* it — which is why a verifier can recompute the verdict from a receipt it
has never seen before.

## What is advisory (and never gates)

The reasoning-tracker tools' contradiction detection, including the optional ML battery
(`check_consistency`). Without the battery this falls back to a deterministic Jaccard floor. These
inform; they do not refuse.

## The engine

The 12 reasoning-tracker tools require the compiled `sagrada` engine (`pip install
sagrada-engine`), whose source is not published. Nothing in this document's certification claims
depends on it: the gate, the receipts, and the verifier are all in this repo, in Python you can
read. If the engine is absent, tracker tools return a clear error naming the missing piece — never
a traceback and never a misleading empty result.
