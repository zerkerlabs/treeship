"""No live AWS calls. All keys are disposable, including the archive signer."""

import json
import unittest
from dataclasses import replace
from pathlib import Path
from time import time
from unittest.mock import patch

import boto3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from moto import mock_aws

from demo import action
from witness import (
    Archive,
    Invalid,
    Run,
    action_id,
    decode,
    digest,
    encode,
    public,
    verify,
)


class Recovery(unittest.TestCase):
    def setUp(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        self.s3 = boto3.client(
            "s3",
            region_name="us-east-1",
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
        )
        self.bucket = "private-example"
        self.s3.create_bucket(Bucket=self.bucket, ObjectLockEnabledForBucket=True)
        self.archive_key, self.owner, self.worker = [
            Ed25519PrivateKey.generate() for _ in range(3)
        ]
        self.run = Run(
            "tenant1",
            "job1",
            "ssn_demo",
            digest(b"policy"),
            digest(b"task"),
            "key_worker",
            public(self.worker),
            public(self.owner),
            public(self.archive_key),
            self.bucket,
            int(time()) + 86400,
        )
        self.archive = Archive(self.s3, self.run, self.archive_key)
        self.opening = self.run.open(self.owner)
        self.first = self.archive.append(self.opening)
        self.data = action(self.worker, 1, None)
        self.record = self.run.step(1, self.first, self.data)

    def test_no_steps_is_never_complete(self):
        bundle = self.archive.export()
        result = verify(self.run, bundle, digest(self.first))
        self.assertEqual(result["records"], 0)
        self.assertEqual(result["closure"], "missing")
        with self.assertRaises(Invalid):
            verify(self.run, [], digest(self.first))

    def test_stale_export_does_not_match_owner_checkpoint(self):
        old = self.archive.export()
        head = self.archive.append(self.record)
        with self.assertRaisesRegex(Invalid, "checkpoint"):
            verify(self.run, old, digest(head))

    def test_bad_signature_never_writes_step(self):
        artifact = action(Ed25519PrivateKey.generate(), 1, None)
        with self.assertRaisesRegex(Invalid, "signature"):
            self.archive.append(self.run.step(1, self.first, artifact))
        self.assertEqual(len(self.archive.export()), 1)

    def test_gap_and_wrong_parent(self):
        with self.assertRaisesRegex(Invalid, "gap"):
            self.archive.append(self.run.step(2, self.first, self.data))
        ack = self.archive.append(self.record)
        with self.assertRaisesRegex(Invalid, "parent"):
            self.archive.append(self.run.step(2, ack, action(self.worker, 2, None)))

    def test_crash_after_data_commit_reuses_version(self):
        original = self.archive.put

        def crash(key, raw):
            if key.endswith("/ack"):
                raise OSError("power loss")
            return original(key, raw)

        with (
            patch.object(self.archive, "put", side_effect=crash),
            self.assertRaises(OSError),
        ):
            self.archive.append(self.record)
        with self.assertRaisesRegex(Invalid, "pending"):
            self.archive.export()
        recovered = self.archive.recover(0, digest(self.first))
        self.assertEqual(len(recovered), 1)
        ack = self.archive.append(self.record)
        self.assertEqual(self.archive.append(self.record), ack)
        self.assertEqual(
            len(self.s3.list_object_versions(Bucket=self.bucket)["Versions"]), 4
        )

    def test_conflicting_bytes_block_export(self):
        self.archive.append(self.record)
        with self.assertRaisesRegex(Invalid, "conflict"):
            self.archive.append(
                self.run.step(1, self.first, action(self.worker, 9, None))
            )
        with self.assertRaisesRegex(Invalid, "conflict"):
            self.archive.export()

    def test_no_ack_when_lock_insufficient(self):
        read = self.s3.get_object

        def weaker(**kwargs):
            result = read(**kwargs)
            if kwargs["Key"].endswith("/1/data"):
                result["ObjectLockMode"] = "GOVERNANCE"
            return result

        with (
            patch.object(self.s3, "get_object", side_effect=weaker),
            self.assertRaisesRegex(Invalid, "retention"),
        ):
            self.archive.append(self.record)
        self.assertEqual(
            len(self.s3.list_object_versions(Bucket=self.bucket)["Versions"]), 3
        )

    def test_delete_marker_does_not_hide_version(self):
        ack = self.archive.append(self.record)
        for obj in self.s3.list_objects_v2(Bucket=self.bucket)["Contents"]:
            self.s3.delete_object(Bucket=self.bucket, Key=obj["Key"])
        self.assertEqual(
            verify(self.run, self.archive.export(), digest(ack))["records"], 1
        )

    def test_mutation_and_substituted_pin_fail(self):
        ack = self.archive.append(self.record)
        bundle = self.archive.export()
        altered = json.loads(encode(bundle))
        altered[1]["version"] = "different"
        with self.assertRaises(Invalid):
            verify(self.run, altered, digest(ack))
        with self.assertRaises(Invalid):
            verify(self.run, bundle[::-1], digest(ack))

        with self.assertRaises(Invalid):
            verify(
                replace(self.run, policy=digest(b"other policy")), bundle, digest(ack)
            )
        with self.assertRaises(Invalid):
            verify(
                replace(self.run, archive=public(Ed25519PrivateKey.generate())),
                bundle,
                digest(ack),
            )

    def test_close_requires_owner_and_exact_head(self):
        ack = self.archive.append(self.record)
        with self.assertRaises(Invalid):
            self.archive.append(self.run.close(self.worker, 2, ack))
        with self.assertRaises(Invalid):
            self.archive.append(self.run.close(self.owner, 2, self.first))
        final = self.archive.append(self.run.close(self.owner, 2, ack))
        result = verify(self.run, self.archive.export(), digest(final))
        self.assertEqual(result["closure"], "owner_signed")
        with self.assertRaisesRegex(Invalid, "closed"):
            self.archive.append(self.run.step(3, final, self.data))

    def test_repository_envelopes_unchanged(self):
        root = Path(__file__).resolve().parents[2] / "receipts"
        pin = json.loads((root / "trust_roots.json").read_text())["roots"][0]
        files = list(
            (root / "ssn_aab97aefa1f8a48c.treeship" / "artifacts").glob("*.json")
        )
        self.assertEqual(len(files), 2)
        for path in files:
            aid, _ = action_id(
                path.read_bytes(),
                pin["public_key"].split(":")[1],
                pin["key_id"],
                "ssn_aab97aefa1f8a48c",
            )
            self.assertEqual(aid, path.stem)

        # This legacy session starts from an external parent. Pin the boundary.
        run = replace(
            self.run,
            job="fixture",
            worker=pin["public_key"].split(":")[1],
            worker_id=pin["key_id"],
            session="ssn_aab97aefa1f8a48c",
            prior_action="art_0519d5f6bba5781844d83f8dfe799e05",
        )
        archive = Archive(self.s3, run, self.archive_key)
        head = archive.append(run.open(self.owner))
        for i, path in enumerate(sorted(files, reverse=True), 1):
            head = archive.append(run.step(i, head, path.read_bytes()))
        entries = Archive(self.s3, run).recover(2, digest(head))
        for item, path in zip(entries[1:], sorted(files, reverse=True), strict=True):
            self.assertEqual(
                decode(json.loads(decode(item["data"]))["artifact"]), path.read_bytes()
            )

    def test_cross_session_substitution(self):
        other = replace(self.run, session="ssn_other", job="other")
        archive = Archive(self.s3, other, self.archive_key)
        first = archive.append(other.open(self.owner))
        with self.assertRaisesRegex(Invalid, "session"):
            archive.append(other.step(1, first, self.data))

    def test_ack_replaced_with_another_signed_ack(self):
        head = self.archive.append(self.record)
        entries = self.archive.export()
        entries[1]["ack"] = entries[0]["ack"]
        with self.assertRaisesRegex(Invalid, "binding"):
            verify(self.run, entries, digest(head))

    def test_expired_promise_is_historical_only(self):
        with patch("witness.time", return_value=self.run.until + 1):
            self.assertEqual(
                verify(self.run, self.archive.export(), digest(self.first))["deadline"],
                "expired",
            )
            with self.assertRaisesRegex(Invalid, "expired"):
                self.archive.append(self.record)

    def test_conflict_cannot_erase_already_pinned_history(self):
        head = self.archive.append(self.record)
        with self.assertRaisesRegex(Invalid, "conflict"):
            self.archive.append(
                self.run.step(1, self.first, action(self.worker, 42, None))
            )
        self.assertEqual(len(self.archive.recover(1, digest(head))), 2)

    def test_truncated_retention_never_returns_ack(self):
        read = self.s3.get_object

        def short(**kwargs):
            result = read(**kwargs)
            result["ObjectLockRetainUntilDate"] = self.archive.until.replace(
                year=2020, day=1
            )
            return result

        with (
            patch.object(self.s3, "get_object", side_effect=short),
            self.assertRaisesRegex(Invalid, "retention"),
        ):
            self.archive.append(self.record)

    def test_same_key_cannot_be_owner_and_worker(self):
        with self.assertRaisesRegex(Invalid, "separate"):
            replace(self.run, owner=self.run.worker)

    def interrupt(self, after_ack=False):
        original = self.archive.put

        def write(key, raw):
            if key.endswith("/ack"):
                if after_ack:
                    original(key, raw)
                raise OSError("lost response")
            return original(key, raw)

        with (
            patch.object(self.archive, "put", side_effect=write),
            self.assertRaises(OSError),
        ):
            self.archive.append(self.record)
        return Archive(self.s3, self.run, self.archive_key)

    def test_recover_pending_without_worker_bytes(self):
        expected = digest(self.record)
        restarted = self.interrupt()
        del self.data, self.record, self.worker, self.archive
        head = restarted.resume(1, digest(self.first), expected)
        self.assertEqual(head, restarted.resume(1, digest(self.first), expected))
        self.assertEqual(len(restarted.recover(1, digest(head))), 2)

    def test_lost_response_returns_identical_checkpoint(self):
        restarted = self.interrupt(after_ack=True)
        original = decode(restarted.export()[1]["ack"])
        with patch.object(
            restarted, "put", side_effect=AssertionError("duplicate write")
        ):
            self.assertEqual(
                restarted.resume(1, digest(self.first), digest(self.record)), original
            )

    def test_resume_requires_independent_intent_and_previous_checkpoint(self):
        restarted = self.interrupt()
        for head, expected in [
            (digest(b"other"), digest(self.record)),
            (digest(self.first), digest(b"other")),
        ]:
            with self.assertRaises(Invalid):
                restarted.resume(1, head, expected)
        with self.assertRaisesRegex(Invalid, "pending"):
            restarted.export()

    def test_resume_rejects_missing_or_superseded_record(self):
        with self.assertRaises(Invalid):
            self.archive.resume(1, digest(self.first), digest(self.record))
        head = self.archive.append(self.record)
        self.archive.append(self.run.close(self.owner, 2, head))
        with self.assertRaises(Invalid):
            self.archive.resume(1, digest(self.first), digest(self.record))

    def test_retry_rechecks_original_worker_signature(self):
        bad = self.run.step(
            1, self.first, action(Ed25519PrivateKey.generate(), 1, None)
        )
        self.archive.put(self.archive.prefix + "1/data", bad)
        with self.assertRaisesRegex(Invalid, "signature"):
            self.archive.resume(1, digest(self.first), digest(bad))

    def test_stream_checkpoints_before_collecting_next_action(self):
        journal = []

        def record(kind, index, value):
            journal.append((kind, index, value))

        def stream():
            yield self.data
            self.assertEqual(journal[-1][0], "ack")
            yield action(
                self.worker,
                2,
                action_id(
                    self.data, self.run.worker, self.run.worker_id, self.run.session
                )[0],
            )

        head = self.archive.collect(stream(), 0, self.first, record)
        self.assertEqual([k for k, i, v in journal], ["intent", "ack", "intent", "ack"])
        self.assertEqual(journal[-1], ("ack", 2, digest(head)))
        self.assertEqual(len(self.archive.recover(2, digest(head))), 3)

    def test_collector_stops_when_owner_journal_is_down(self):
        def down(*args):
            raise OSError("journal offline")

        with self.assertRaises(OSError):
            self.archive.collect([self.data], 0, self.first, down)
        self.assertEqual(len(self.archive.export()), 1)
