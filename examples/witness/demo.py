"""Disposable worker and simulated private archive. No real AWS credentials used."""

import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from moto import mock_aws

from witness import (
    ACTION,
    Archive,
    Run,
    action_id,
    digest,
    encode,
    public,
    sign,
    verify,
)


def action(key, number, parent):
    statement = {
        "type": "treeship/action/v1",
        "timestamp": "2026-12-12T00:00:00Z",
        "actor": "agent://demo",
        "action": "demo.step",
        "meta": {"session_id": "ssn_demo", "number": number},
    }
    if parent:
        statement["parentId"] = parent
    return sign(key, "key_worker", ACTION, statement)


@mock_aws
def demo(out):
    out.mkdir(mode=0o700)
    s3 = boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    bucket = "treeship-witness-demo"
    s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
    owner, archive_key, worker = [Ed25519PrivateKey.generate() for _ in range(3)]
    until = int((datetime.now(UTC) + timedelta(days=7)).timestamp())
    run = Run(
        "demo",
        "job1",
        "ssn_demo",
        digest(b"example policy"),
        digest(b"example task"),
        "key_worker",
        public(worker),
        public(owner),
        public(archive_key),
        bucket,
        until,
    )
    (out / "pins.json").write_bytes(encode(vars(run)))
    archive = Archive(s3, run, archive_key)
    ack = archive.append(run.open(owner))
    parent = None
    with tempfile.TemporaryDirectory() as workspace:
        for i in range(1, 19):
            data = action(worker, i, parent)
            (Path(workspace) / f"{i}.json").write_bytes(data)
            if i == 18:
                break
            ack = archive.append(run.step(i, ack, data))
            parent, _ = action_id(data, run.worker, run.worker_id, run.session)
    checkpoint = digest(ack)
    del worker, archive, archive_key, data, ack, owner, parent
    print("Simulated archive. Worker directory removed. No closing record.")
    entries = Archive(s3, run).export()
    (out / "prefix.json").write_bytes(encode(entries))
    print(verify(run, entries, checkpoint))
    print("Trusted checkpoint:", checkpoint)


if __name__ == "__main__":
    import sys

    demo(Path(sys.argv[1]))
