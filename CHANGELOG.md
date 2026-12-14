# Changelog

## 0.3.2 — 2026-12-14

- Added Official MCP Registry `server.json` (`io.github.Cruxia-Labs/sagrada-mcp`) and PyPI verification marker.
- Linked [`sagrada-distill`](https://github.com/Cruxia-Labs/sagrada-distill) as the public offline `.crux` repository-history builder.

## 0.3.1 — 2026-12-08

**Security release. If you are running 0.3.0, upgrade.** Every defect in the first
section below is present in 0.3.0 as published, and several of them put secrets into
artifacts this product tells you to share.

### Secrets could reach a signed receipt

Receipts are meant to be handed to strangers — that is the whole point of them — so a
value that reaches a receipt is a value you have published.

- **The `resource` string was copied verbatim** into every receipt and into the action
  binding. A deploy target of `https://user:sk-live-…@prod.example.com` put a live
  credential into a signed artifact, routing around every other redaction. URL userinfo
  and query *values* are now digested structurally, wherever they appear; host, path and
  parameter names survive, so `deploy://staging` still reads as itself.
- **URL path segments were not redacted.** A webhook or signed-URL token living in a path
  (`/services/T00/B01/<token>`) walked past a redactor that only covered userinfo and
  query strings. Scheme and host survive; everything after the host is digested.
- **Command entity names took the first non-flag word**, so
  `curl -H "Authorization: Bearer sk-live-…"` wrote the token into an entity *name* —
  signed, returned to the model, appended to the ledger. A second token is emitted only
  when it is a plain subcommand verb (`git push`, `pip install` still work); an operand is
  a value, never an identity.
- **`list_beliefs` returned policy-authored `env:` values verbatim** to the model.
  `.env`-derived values were already digested; a rule a human wrote in the policy file was
  not.
- **Non-string and stringified-JSON resources** bypassed redaction entirely by not looking
  like the shape the redactor expected.

### The gate could be crashed into allowing an action

An exception escaping the gate reaches the host hook's fail-open handler, which turns
"could not decide" into "the action proceeds." Three routes are closed:

- A version component of several thousand digits raised inside `int()` (CPython refuses
  conversions past 4300 digits) — the size guard sat *after* the conversion and could
  never fire.
- A deeply nested resource raised `RecursionError` out of `json.loads`.
- A format character other than the six that were named by hand still hid a stringified
  container. Detection is by Unicode *category* now, not by list.

### Write protection

The `path:` family is the real write boundary. It is now measured by executing 56
destructive command templates against a sandbox and comparing the verdict to what
happened on disk: **51 halt, 0 silent.**

- `FOO=1 sudo rm -f AGENTS.lock` was silent — two code paths composed the same two
  helpers in opposite orders.
- `rm -f $PWD/CLAUDE.md` was silent — unresolvable characters were checked on the command
  head and never on its operands. `$PWD` is now *resolved* (the gate is told the working
  directory); every other variable remains unresolvable.
- `xargs rm -f < targets.txt` was silent — operands living in a redirected file.
- A lone `&`, a backslash-escaped quote, a doubled `--`, and several wrapper flags each
  hid the command behind them.

The five templates that remain reduce to four shapes whose target cannot be known without
running the command — `eval`, `xargs` reading operands from a file, and an inline program
given to an interpreter (`python3 -c`, `perl -e`). **All four announce.** See
`SCOPE_OF_CERTIFICATION.md`: ban **both** `cmd:unresolved` and `cmd:inline-program`, since
a repo banning only the first does not stop `python3 -c`.

### Receipts and verification

- **The producer emitted numbers the published verifier refuses.** A non-integer float was
  formatted by a repr-to-ECMAScript conversion that was wrong in half the cases sampled,
  so a receipt could be minted that `er1-verify` would reject. Producer and bundled
  verifier are integers-only now, matching the frozen spec. `er1-spec` and the golden
  vectors are unchanged.
- **A signature had three valid spellings.** Padded base64, the standard `+/` alphabet and
  the canonical form all verified, so two byte-different files could both be genuine —
  defeating "flip one byte and verification fails." Only the canonical spelling is
  accepted.
- **The bundled verifier disagreed with the producer** on Unicode normalization, so a
  legitimate receipt containing non-NFC text failed while normalization-equivalent
  tampering was invisible.
- **The receipt chain forked under concurrency** — 100 receipts produced 52 distinct
  sequence numbers. The read-mint-advance step is now atomic. Reloading beliefs could also
  race an in-flight check.
- **`verify_receipt` now states its chain scope**, and the scope is real: each run seeds
  its own chain root, so receipts from different runs are distinguishable. The note shipped
  in an earlier draft told readers to group by a value that was constant everywhere, which
  separated nothing.

### Key handling

An operator key that is committed to the repo — or merely present anywhere in git
*history* — is now reported as `key_tier: "repo-exposed"` rather than `"repo"`. A key that
has been in history is a key that has been published, whether or not it is in the working
tree. The frozen verifier passes the field through unchanged.

### Supply chain

`sagrada_mcp` imported `sagrada_preflight` and `sagrada_tracker` by bare name, preferring
whatever was installed and falling back to its own bundled copies. Neither name was
registered, nor was `chain_receipt_core`, whose canonicalizer decides which bytes get
signed. Anything published under those names would have silently replaced the gate.

The bundled copies now always win, with no fallback. Stated positively: a receipt stamped
`sagrada-mcp/0.3` must have been produced by the code that shipped in `sagrada-mcp 0.3` —
the copy the tests run against and reviewers read. The three names are now registered as
reserved placeholders that contain no implementation.

### Honesty fixes

- `check_consistency` reported a clean result when *nothing had been compared*; it now
  distinguishes "checked and agreed" from "could not check."
- Two tests covering the signature-malleability defect skipped whenever the randomly
  generated key happened not to exercise the case — coverage was a coin flip. They retry.
- `.crux` artifacts are signed with a key derived from a public phrase in the source. That
  proves **reproducibility, not tamper-resistance**, and the documentation said otherwise.

## 0.3.0

Initial public release.
