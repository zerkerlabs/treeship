# Treeship Witness | Recovery experiment

Can a reviewer recover a signed action after the worker disappears before session close?

This standalone Python experiment registers an assignment, retains individual
Treeship action envelopes in an S3-compatible versioned archive and verifies a
recovered prefix against an independently supplied checkpoint. No changes to
the Treeship CLI, SDKs, existing receipt encodings, Hub or default capture.
The demo uses Moto in process, disposable keys and synthetic events. It does
not test AWS isolation, durability, IAM or host compromise. Do not use with
customer data or as a production gate.

## Run locally

From this directory in a repository checkout, use Python 3.11+.

```sh
python3 -m venv /tmp/witness-venv
. /tmp/witness-venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v
work=$(mktemp -d)
python demo.py "$work/reviewer"
```

The owner opens a run before work begins. The worker creates 18 actions,
archives 17, then loses its temporary directory without closing. A new
reader rebuilds the index from object versions with no signing keys. Copy
the printed sha256 checkpoint into the command below. Use a new extraction
directory. The demo writes only public pins, a digest journal and the exported records.

```sh
python witness.py "$work/reviewer/prefix.json" \
  --pins "$work/reviewer/pins.json" --checkpoint 'sha256:REPLACE' \
  --extract "$work/actions"
```

Expect 17 recovered envelopes and closure **missing**. Add
`--require-close` to exit 2 for this case. Extraction is still allowed for
an incomplete but verified prefix. Invalid evidence exits nonzero before
extraction. Without that flag, success means only that the supplied prefix
matches the checkpoint. It gives no permission to accept the work.
A valid owner close binds the last acknowledgment and sequence. It says
nothing about actions omitted before capture or whether the work was correct.

For a disconnected check, take only witness.py, Python with cryptography
installed, and the exported evidence. Supply the Run pins and the last
acknowledged index and digest separately from the trusted owner. The demo
co-locates these for convenience. A worker allowed to choose the checkpoint
could supply a valid older history. A second reader needs no AWS access
once the export is available. A historical acknowledgment does not prove
the archive can currently restore the data.

## Boundaries and integration

- Run is trusted configuration. Use fresh tenant/job and session identifiers,
  a pinned task and policy digest, independent owner, worker and archive keys,
  bucket and a fixed UTC retention deadline in epoch seconds. The archive
  operator sets these values. Never take pins from the submitting worker.
- A trusted collector calls Archive.append with Run.open(owner), then
  Run.step(index, previous_ack_bytes, original_envelope_bytes) for each
  action and finally Run.close(owner, next_index, previous_ack_bytes).
  Save each returned acknowledgment digest and index outside the worker
  before relying on it. Worker actions sign their session, not the owner’s
  task. Authenticated assignment routing and unique session enrollment are
  external requirements. There is no network-facing endpoint.
- Only linear, single-signer v1 action envelopes with meta.session_id are
  supported. Parent IDs are SHA-256 over DSSE PAE, truncated to 16 bytes,
  as in Treeship core. An external parent of the first action requires an
  explicit prior_action pin. Ancestors outside that boundary are unverified.
  The fixture test round-trips both committed repository action files byte
  for byte. This checks the envelopes, not the legacy package as a whole.
- Outer experiment records use sorted, compact ASCII JSON. The owner signs
  the open and close controls. Each record binds the Run context and previous
  signed acknowledgment digest. Each archive acknowledgment signs the context,
  sequence, exact data digest, S3 version, bucket and retention deadline.
  Witness v0 controls are private to this example. Existing envelopes are
  opaque bytes for storage. No tool outputs, diffs or referenced blobs are
  copied unless already inside the envelope. A digest cannot recover those bytes.
- Use a trusted, serialized writer per job. Each index has data and ack objects
  under witness-v0/TENANT/JOB/INDEX/. The writer checks the exact version,
  bytes, compliance mode and retention deadline before signing and reads back
  the locked acknowledgment before returning. Retry the same bytes after
  interruption. Conflicting submissions freeze normal export and ingestion.
  Archive.recover(index, checkpoint) still recovers a previously pinned prefix
  when a later upload is pending or a conflict marker exists. Never use that
  forensic read to clear an outstanding conflict. Multiple data versions at
  one key require manual investigation. The reader ignores delete markers.
- This deliberately small implementation rechecks the prefix at each append.
  Limit 128 entries including controls, 256 KiB per encoded record.
  Repeated scans cost quadratic reads. A durable checkpoint index, serialized
  service, managed keys, quotas and admission controls remain future work.

## Before any real archive pilot

Use a separate private account, block public access and separate the worker,
writer, reviewer and retention administrator. The worker must have no archive
credentials. Restrict the writer to conditional creates and version reads,
list and retention checks in its scope. Deny deletion and mutable retention
administration. Readers need only authorized version reads and listing.
Protect decryption keys and historical trust pins throughout retention.
Stop a compromised writer, preserve its last trusted checkpoint, investigate
and enroll a fresh run with new keys. Never silently rotate a pin in an
existing history.

Review privacy, retention duration and cost before locking any content.
Compliance locks cannot normally be shortened. Test key recovery, clock
bounds, readback, actual credential separation and disaster recovery in
a separately authorized sandbox. A local spool is still local. Hold any
protected acceptance during an outage. No live account setup, repository
webhook, automatic daemon forwarding, PR capture or merge enforcement is
part of this experiment.

## Streaming and restart

After the trusted operator records the opening acknowledgment, call
`archive.collect(envelopes, index, head, persist)` with an ordered iterator of
original DSSE envelope bytes, the last acknowledged index and the original
signed acknowledgment bytes. Only send events selected for this run.
The example streams synthetic actions from the worker. It does not watch
a checkout or grant the worker access to archive credentials.

The caller provides a durable, run-scoped journal. Before each append,
`persist("intent", index, digest)` saves the expected record digest. After
readback, `persist("ack", index, digest)` saves the checkpoint. The collector
stops on error. Keep this journal independent of both the worker and the
archive. The demo uses a local file outside the disposable directory to
illustrate ordering. It does not provide separate administrative custody.

On restart with a pending intent, load the previous checkpoint digest and
the pending record digest from that journal. Under the same single-writer
lease, call `archive.resume(index, previous_digest, pending_digest)`. Save
the returned acknowledgment digest before continuing. If S3 stored only
the data, resume revalidates it before signing. If the response was lost,
resume returns the existing exact acknowledgment. Missing data, a fork,
a stale checkpoint or different bytes stop recovery. Preserve the last
verified prefix and report the gap. Never invent a replacement or sign a
close on behalf of a lost worker.
