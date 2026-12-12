"""Experimental single-stream recovery. No network listener or production CLI."""

import argparse
import base64
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ACTION = "application/vnd.treeship.action.v1+json"
CONTROL = "application/vnd.treeship.witness-control.v0+json"
ACK = "application/vnd.treeship.witness-retention.v0+json"
LIMIT = 128
MAX_BYTES = 256 * 1024


class Invalid(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def encode(obj):
    # Only our outer records use this encoding. Never reserialize a Treeship payload.
    return json.dumps(
        obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def parse(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON key")
        return result

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode(value):
    raw = base64.urlsafe_b64decode(value + "==")
    require(b64(raw) == value, "noncanonical base64url")
    return raw


def public(key):
    return b64(key.public_key().public_bytes_raw())


def pae(kind, raw):
    return b"DSSEv1 %d %s %d " % (len(kind.encode()), kind.encode(), len(raw)) + raw


def sign(key, kid, kind, statement):
    raw = encode(statement)
    return encode(
        {
            "payloadType": kind,
            "payload": b64(raw),
            "signatures": [{"keyid": kid, "sig": b64(key.sign(pae(kind, raw)))}],
        }
    )


def authenticate(envelope, pin, kid, kind):
    env = parse(envelope)
    require(
        set(env) == {"payloadType", "payload", "signatures"}
        and env["payloadType"] == kind,
        "unexpected envelope",
    )
    signatures = env["signatures"]
    require(
        isinstance(signatures, list)
        and len(signatures) == 1
        and signatures[0]["keyid"] == kid,
        "unexpected signer",
    )
    raw = decode(env["payload"])
    message = pae(kind, raw)
    try:
        Ed25519PublicKey.from_public_bytes(decode(pin)).verify(
            decode(signatures[0]["sig"]), message
        )
    except InvalidSignature as exc:
        raise Invalid("invalid signature") from exc
    return raw, message


def action_id(envelope, pin, kid, session):
    """Verify one original action signature, not a package or an actor certificate."""
    raw, message = authenticate(envelope, pin, kid, ACTION)
    obj = parse(raw)
    require(
        obj["type"] == "treeship/action/v1" and obj["meta"]["session_id"] == session,
        "wrong action or session",
    )
    return "art_" + hashlib.sha256(message).hexdigest()[:32], obj.get("parentId")


@dataclass(frozen=True)
class Run:
    """Out-of-band operator pins. One linear stream, one worker key, fixed deadline."""

    tenant: str
    job: str
    session: str
    policy: str
    task: str
    worker_id: str
    worker: str
    owner: str
    archive: str
    bucket: str
    until: int
    prior_action: str | None = None

    def __post_init__(self):
        for name in (self.tenant, self.job, self.session, self.worker_id):
            require(re.fullmatch(r"[a-zA-Z0-9_-]{1,100}", name), "unsafe identifier")
        if self.prior_action is not None:
            require(
                re.fullmatch(r"art_[a-f0-9]{32}", self.prior_action),
                "invalid prior action",
            )
        for field in (self.policy, self.task):
            require(re.fullmatch(r"sha256:[a-f0-9]{64}", field), "invalid digest")
        require(type(self.until) is int and self.until > 0, "invalid deadline")
        require(
            len({self.worker, self.owner, self.archive}) == 3, "roles must be separate"
        )
        for pin in (self.worker, self.owner, self.archive):
            require(len(decode(pin)) == 32, "bad public key")

    @property
    def context(self):
        return digest(encode(asdict(self)))

    def control(self, key, kind, index, previous):
        body = {
            "context": self.context,
            "kind": kind,
            "index": index,
            "previous": previous,
        }
        return encode(dict(body, control=b64(sign(key, "owner", CONTROL, body))))

    def open(self, key):
        return self.control(key, "open", 0, None)

    def step(self, index, previous, envelope):
        return encode(
            {
                "context": self.context,
                "kind": "step",
                "index": index,
                "previous": digest(previous),
                "artifact": b64(envelope),
            }
        )

    def close(self, key, index, previous):
        return self.control(key, "close", index, digest(previous))


def check_record(run, raw, index, previous, parent):
    require(len(raw) <= MAX_BYTES, "record too large")
    record = parse(raw)
    require(
        encode(record) == raw and record["context"] == run.context, "context mismatch"
    )
    require(
        type(record["index"]) is int
        and record["index"] == index
        and record["previous"] == previous,
        "index or prior acknowledgment mismatch",
    )
    kind = record["kind"]
    require(
        (kind == "open" and index == 0) or (index > 0 and kind in ("step", "close")),
        "unexpected record kind",
    )
    if kind == "step":
        require(
            set(record) == {"kind", "index", "previous", "context", "artifact"},
            "unexpected step fields",
        )
        env = decode(record["artifact"])
        aid, prior = action_id(env, run.worker, run.worker_id, run.session)
        require(prior == parent, "wrong action parent")
        return aid
    require(kind != "close" or index > 1, "empty close")
    signed, _ = authenticate(decode(record.pop("control")), run.owner, "owner", CONTROL)
    require(signed == encode(record), "control binding mismatch")
    return run.prior_action if kind == "open" else parent


def acknowledgment(run, index, raw, version):
    # raw commits to the previous signed acknowledgment, recursively binding the prefix.
    return {
        "context": run.context,
        "index": index,
        "record": digest(raw),
        "version": version,
        "bucket": run.bucket,
        "until": run.until,
    }


def verify(run, entries, checkpoint):
    """Verify the supplied prefix against a separately retained checkpoint."""
    require(
        isinstance(entries, list) and 0 < len(entries) <= LIMIT,
        "empty or excessive export",
    )
    prior = parent = None
    closed = False
    for index, item in enumerate(entries):
        require(not closed, "already closed")
        raw = decode(item["data"])
        parent = check_record(run, raw, index, prior, parent)
        closed = parse(raw)["kind"] == "close"
        ack = decode(item["ack"])
        payload, _ = authenticate(ack, run.archive, "archive", ACK)
        require(
            payload == encode(acknowledgment(run, index, raw, item["version"])),
            "archive binding mismatch",
        )
        prior = digest(ack)
    require(prior == checkpoint, "checkpoint mismatch")
    return {
        "records": len(entries) - 1 - int(closed),
        "deadline": "expired" if time() >= run.until else "within_window",
        "closure": "owner_signed" if closed else "missing",
        "retention_attested_until": run.until,
        "checkpoint": prior,
        "scope": "archived prefix only",
        "current_availability": "unknown",
        "last_action": parent if len(entries) > 1 else None,
    }


class Archive:
    """Trusted operator process. Rebuild from locked versions, no worker-owned index."""

    def __init__(self, s3, run, key=None):
        require(key is None or public(key) == run.archive, "wrong archive signer")
        self.s3, self.run, self.key = s3, run, key
        self.prefix = f"witness-v0/{run.tenant}/{run.job}/"
        self.until = datetime.fromtimestamp(run.until, UTC)

    def versions(self, *, historical=False):
        index = {}
        pages = self.s3.get_paginator("list_object_versions")
        for page in pages.paginate(Bucket=self.run.bucket, Prefix=self.prefix):
            for obj in page.get("Versions", []):
                key = obj["Key"]
                if historical and key.endswith("/conflict"):
                    continue
                require(
                    key not in index and not key.endswith("/conflict"),
                    "archive conflict",
                )
                require(
                    obj["VersionId"] not in ("", "null", None), "versioning required"
                )
                index[key] = obj["VersionId"]
        return index

    def read(self, key, version):
        obj = self.s3.get_object(Bucket=self.run.bucket, Key=key, VersionId=version)
        with obj["Body"] as body:
            require(
                obj.get("VersionId") == version
                and obj.get("ObjectLockMode") == "COMPLIANCE"
                and obj.get("ObjectLockRetainUntilDate")
                and obj["ObjectLockRetainUntilDate"] >= self.until,
                "insufficient retention",
            )
            data = body.read(MAX_BYTES + 1)
            require(len(data) <= MAX_BYTES, "oversize read")
            return data

    def put(self, key, raw):
        # One operator writer per job. Conditional writes also fence simultaneous retries.
        require(self.until > datetime.now(UTC), "retention expired")
        self.s3.put_object(
            Bucket=self.run.bucket,
            Key=key,
            Body=raw,
            IfNoneMatch="*",
            ChecksumAlgorithm="SHA256",
            ChecksumSHA256=base64.b64encode(hashlib.sha256(raw).digest()).decode(),
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=self.until,
        )

    def load(self, versions, limit):
        entries = []
        for i in range(limit):
            path = self.prefix + str(i)
            data, ack = path + "/data", path + "/ack"
            require(data in versions and ack in versions, "pending or missing record")
            entries.append(
                {
                    "data": b64(self.read(data, versions[data])),
                    "version": versions[data],
                    "ack": b64(self.read(ack, versions[ack])),
                }
            )
        return entries

    def export(self):
        versions = self.versions()
        require(
            len(versions) % 2 == 0 and len(versions) <= 2 * LIMIT,
            "pending or excessive records",
        )
        return self.load(versions, len(versions) // 2)

    def recover(self, index, checkpoint):
        """An interrupted next write must not prevent recovery of an earlier prefix."""
        require(type(index) is int and 0 <= index < LIMIT, "invalid checkpoint index")
        entries = self.load(self.versions(historical=True), index + 1)
        verify(self.run, entries, checkpoint)
        return entries

    def collect(self, envelopes, index, head, persist):
        """Forward one run's ordered original envelopes from an authenticated source.

        The trusted caller owns index/head. persist(kind, index, digest) must be
        durable before returning. Stop consuming on either side's failure.
        """
        require(self.key is not None, "read only")
        require(type(index) is int and 0 <= index < LIMIT, "invalid starting index")
        versions = self.versions()
        require(len(versions) == 2 * (index + 1), "reconcile archive before collecting")
        state = verify(self.run, self.load(versions, index + 1), digest(head))
        require(state["closure"] == "missing", "already closed")
        parent = state["last_action"] if index else self.run.prior_action
        for envelope in envelopes:
            index += 1
            require(index < LIMIT - 1, "reserve space for close")
            require(len(envelope) <= MAX_BYTES, "envelope too large")
            raw = self.run.step(index, head, envelope)
            parent = check_record(self.run, raw, index, digest(head), parent)
            persist("intent", index, digest(raw))
            head = self.append(raw)
            persist("ack", index, digest(head))
        return head

    def resume(self, index, previous, expected):
        """Finish one interrupted append from the owner's journal and locked bytes.

        previous and expected are the independently journaled checkpoint and
        record digest. Never derive either from the unacknowledged S3 tail.
        """
        require(self.key is not None, "read only")
        require(type(index) is int and 0 < index < LIMIT, "invalid resume index")
        versions = self.versions()
        path = self.prefix + str(index)
        data, ack = path + "/data", path + "/ack"
        require(
            data in versions and len(versions) == 2 * index + 1 + int(ack in versions),
            "missing or superseded tail",
        )
        raw = self.read(data, versions[data])
        require(digest(raw) == expected, "unexpected pending record")
        record = parse(raw)
        require(
            record["index"] == index and record["previous"] == previous,
            "pending checkpoint mismatch",
        )
        # Re-enter the normal checks for signature, ancestry, retention and close.
        return self.append(raw)

    def append(self, raw):
        require(time() < self.run.until, "retention expired")
        require(self.key is not None, "read only")
        require(len(raw) <= MAX_BYTES, "record too large")
        index = parse(raw)["index"]
        versions = self.versions()
        require(
            type(index) is int and 0 <= index < LIMIT and index * 2 <= len(versions),
            "sequence gap",
        )
        prefix = self.load(versions, index)
        previous = parent = None
        if prefix:
            previous = digest(decode(prefix[-1]["ack"]))
            state = verify(self.run, prefix, previous)
            require(state["closure"] == "missing", "already closed")
            parent = state["last_action"] if index > 1 else self.run.prior_action
        check_record(self.run, raw, index, previous, parent)
        path = self.prefix + str(index)
        data, ack = path + "/data", path + "/ack"
        if data not in versions:
            require(len(versions) == 2 * index, "unexpected archive suffix")
            self.put(data, raw)
            versions = self.versions()
        version = versions[data]
        original = self.read(data, version)
        if original != raw:
            self.put(
                path + "/conflict",
                encode({"expected": digest(original), "received": digest(raw)}),
            )
            raise Invalid("record conflict")
        expected = acknowledgment(self.run, index, raw, version)
        if ack not in versions:
            require(len(versions) == 2 * index + 1, "unexpected uncommitted suffix")
            self.put(ack, sign(self.key, "archive", ACK, expected))
            versions = self.versions()
        result = self.read(ack, versions[ack])
        payload, _ = authenticate(result, self.run.archive, "archive", ACK)
        require(payload == encode(expected), "wrong acknowledgment")
        return result


def limited_read(path, limit):
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    require(len(raw) <= limit, "input too large")
    return raw


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify a Witness v0 prefix offline")
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--require-close", action="store_true")
    parser.add_argument(
        "--extract",
        type=Path,
        help="Create a new directory for verified action envelopes",
    )
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--checkpoint", required=True)
    args = parser.parse_args()
    try:
        entries = parse(limited_read(args.bundle, 2 * LIMIT * MAX_BYTES))
        result = verify(
            Run(**parse(limited_read(args.pins, 8192))),
            entries,
            args.checkpoint,
        )
        if args.extract:
            args.extract.mkdir(mode=0o700)
            for i, item in enumerate(entries[1 : 1 + result["records"]], start=1):
                env = decode(parse(decode(item["data"]))["artifact"])
                with (args.extract / f"{i:04d}.json").open("xb") as dest:
                    dest.write(env)
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        OSError,
        RecursionError,
    ) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    if args.require_close and result["closure"] != "owner_signed":
        parser.exit(2, "required owner close is missing\n")
