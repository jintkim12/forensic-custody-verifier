# Forensic Custody Verifier · EV-014

**Intake decision — hold.** The submitted copy of `relay-queue.ndjson` is 150 bytes and matches the acquisition SHA-256. The last supplied receipt places EV-014 with the evidence custodian at 10:08 UTC on November 19, 2026. A separate checkpoint signed at 12:00 UTC records four receipts. The package contains three.

**[Open the exhibit intake record](https://jintkim12.github.io/forensic-custody-verifier/)** · [Verification JSON](evidence/report.json) · [Verifier source](verifier.mjs)

[![Interactive examination of the truncated custody log](preview.png)](https://jintkim12.github.io/forensic-custody-verifier/)

## Package index

All six packages use synthetic evidence. Select a package in the intake record to inspect its handoffs, individual signature checks, and expected and presented receipt digests. The **File digests** view also accepts a local copy up to 16 MiB and computes its SHA-256 in the browser.

| Package | Result | What the reviewer can establish |
| --- | --- | --- |
| Complete transfer | Accept | All four receipts, the artifact and the terminal checkpoint agree. |
| Missing countersignature | Hold | The third receipt has a valid release signature but lacks acknowledgment from the receiving custodian. |
| Same size, different bytes | Hold | All four handoffs verify. One digit in the 150-byte artifact differs from the acquisition copy. |
| Authentic but incomplete | Hold | Three genuine receipts form a consistent prefix. The pinned witness checkpoint commits to a fourth receipt and a different final hash. |
| Signed by the wrong role | Hold | An observer has a registered key and signs the archival deposit. The role policy reserves this action for the archivist. |
| Clock runs backward | Hold | The signatures verify, but the third handoff predates the second by 18 minutes. |

## Reproduce the review

Use Node.js 24. All dependencies come with Node. The CLI performs verification locally and reads only the files passed to it or bundled with the lab.

```sh
node cli.mjs --case reference
node cli.mjs --case truncated-log
node cli.mjs --case reference --artifact fixtures/changed.ndjson
node --test tests/verifier.test.mjs
node cli.mjs --check
node build-ui.mjs --check
```

For a single case, exit code **0** means accept, **2** means hold for review, and **1** means the input or trust reference could not be processed. Use `--bundle path/to/receipts.json` or `--artifact path/to/exhibit` to inspect another presentation against the selected case's pinned reference. Use `node cli.mjs --report evidence/report.json` and then `node build-ui.mjs` to rebuild the browser view. The browser displays the CLI's computed report.

## Verification procedure

1. **Establish trust.** The verifier pins a fingerprint of the public-key directory and role policy. It checks the witness's Ed25519 signature on the selected checkpoint, then checks the checkpoint against an independently configured SHA-256 pin for that exercise. This second check prevents substituting an older, legitimately signed endpoint. The witness binds the stream, artifact identity, acquisition digest and length, final receipt digest, sequence count and observation time.
2. **Inspect the bytes.** Hash the presented file and compare its SHA-256 and length to the witnessed acquisition. The changed-bytes case has the same length as the reference. Comparing filenames or sizes alone misses it.
3. **Check each handoff.** Verify a receiving signature at collection and separate releasing and receiving signatures on every subsequent transfer. Signatures cover the complete payload with distinct role labels. Check the previous holder against the sender and evaluate the allowed role transition.
4. **Reconstruct the chain.** The sequence advances by one; the first receipt has a null predecessor; each later receipt binds the previous payload digest. Each entry binds the stream, item ID and acquisition digest. Timestamps must be valid UTC seconds, nondecreasing, and no later than the signed checkpoint.
5. **Close against the checkpoint.** Compare the observed receipt count and final payload digest to the pinned endpoint. Missing signatures can leave the payload hash chain intact because signatures are detached. The signature check catches that case independently.

### Reproducibility and trust boundaries

- `fixtures/` contains the presented files and receipt bundles. `trust/` contains public keys, the role policy and separate checkpoint envelopes. Each alternate signed-history case has its own pinned reference. The verifier chooses the reference through a fixed catalog outside the bundle.
- Receipts use this lab's versioned, deterministic JSON encoding. Object keys are sorted recursively, arrays preserve order, numbers must be safe integers, and signed bytes use UTF-8 with a purpose prefix. The tests exercise signature substitution, key directory changes, checkpoint rollback, wrong scopes, invalid dates, empty logs and exact fixture regeneration.
- `tools/build-fixtures.mjs` regenerates the corpus using deliberately public test seeds. Anyone can generate those signatures. The exercises measure whether the verification logic detects the specified discrepancies. Real use would require trusted acquisition, private keys under separate control, independent checkpoint delivery, and trusted clocks.
- Passing establishes consistency with the supplied reference as of its observation time. The lab cannot establish how the artifact was originally acquired, who physically possessed a key, why a receipt is missing, or the legal admissibility of evidence.
