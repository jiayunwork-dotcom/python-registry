#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Behavioral tests for per-HvLE atomic recovery.

These tests intentionally use only the standard library so they can run in
minimal environments:

    python3 -I -m unittest tests.test_atomic_recovery -v

or directly:

    python3 -I tests/test_atomic_recovery.py
"""

from __future__ import absolute_import

import hashlib
import io
import os
import shutil
import struct
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import sys
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from Registry import Registry, RegistryLog, RegistryParse

# Python 2.7's standard unittest does not provide subTest().
if not hasattr(unittest.TestCase, "subTest"):
    from contextlib import contextmanager

    @contextmanager
    def _sub_test(self, msg=None, **params):
        yield

    unittest.TestCase.subTest = _sub_test

SAMPLE_ROOT = os.path.join(ROOT, "testing", "reg_samples")
FOUR_FIXTURES = (
    "new_log_1",
    "new_log_1_reversed",
    "new_log_2",
    "new_log_2_reversed",
)
GOLDEN_MD5 = {
    "new_log_1": "c0c1a69518ea848eb5f416cc4d00ed28",
    "new_log_1_reversed": "c0c1a69518ea848eb5f416cc4d00ed28",
    "new_log_2": "66639cf93ae484945cb14830c39de971",
    "new_log_2_reversed": "66639cf93ae484945cb14830c39de971",
}


def sample_path(sample, name):
    return os.path.join(SAMPLE_ROOT, sample, name)


def read_sample(sample, name):
    with open(sample_path(sample, name), "rb") as handle:
        return handle.read()


def md5(data):
    return hashlib.md5(data).hexdigest()


def uint32(value):
    return RegistryLog._uint32(value)


def next32(value):
    return RegistryLog._next_uint32(value)


def rewrite_regf_header(buf, sequence=None, hbins_size=None, flags=None):
    """Return a REGF buffer with fields rewritten and checksum recalculated."""
    result = bytearray(buf)
    if sequence is not None:
        sequence = uint32(sequence)
        result[0x4:0xC] = struct.pack("<II", sequence, sequence)
    if hbins_size is not None:
        result[0x28:0x2C] = struct.pack("<I", uint32(hbins_size))
    if flags is not None:
        result[0x90:0x94] = struct.pack("<I", uint32(flags))

    checksum = RegistryParse.REGFBlock(bytes(result), 0, False).calculate_checksum()
    result[0x1FC:0x200] = struct.pack("<I", uint32(checksum))
    return bytes(result)


def resign_hvle(buf, offset):
    """Recompute Hash-1 and Hash-2 after mutating an HvLE."""
    result = bytearray(buf)
    entry = RegistryParse.HvLEBlock(bytes(result), offset, None)
    hash1 = entry.calculate_hash_1()
    result[offset + 0x18:offset + 0x20] = struct.pack("<Q", hash1)

    entry = RegistryParse.HvLEBlock(bytes(result), offset, None)
    hash2 = entry.calculate_hash_2()
    result[offset + 0x20:offset + 0x28] = struct.pack("<Q", hash2)
    return bytes(result)


class FaultyBytesIO(io.BytesIO):
    """BytesIO with one configurable write exception or short write."""

    def __init__(self, initial=b"", fail_on=None, mode="exception"):
        super(FaultyBytesIO, self).__init__(initial)
        self.fail_on = fail_on
        self.mode = mode
        self.write_calls = 0
        self.failures = 0

    def write(self, data):
        self.write_calls += 1
        if self.fail_on is not None and self.write_calls == self.fail_on and self.failures == 0:
            self.failures += 1
            if self.mode == "exception":
                raise OSError("synthetic one-shot write failure")
            if self.mode == "short":
                short_count = max(1, len(data) // 2)
                super(FaultyBytesIO, self).write(data[:short_count])
                return short_count
        return super(FaultyBytesIO, self).write(data)


class FaultyFile(object):
    """Real binary file wrapper used to exercise truncate/rollback on disk."""

    def __init__(self, path, fail_on=None, mode="exception"):
        self.raw = open(path, "r+b")
        self.fail_on = fail_on
        self.mode = mode
        self.write_calls = 0
        self.failures = 0

    def read(self, size=-1):
        return self.raw.read(size)

    def seek(self, offset, whence=0):
        return self.raw.seek(offset, whence)

    def tell(self):
        return self.raw.tell()

    def flush(self):
        return self.raw.flush()

    def truncate(self, size=None):
        if size is None:
            return self.raw.truncate()
        return self.raw.truncate(size)

    def write(self, data):
        self.write_calls += 1
        if self.fail_on is not None and self.write_calls == self.fail_on and self.failures == 0:
            self.failures += 1
            if self.mode == "exception":
                raise OSError("synthetic one-shot disk write failure")
            short_count = max(1, len(data) // 2)
            self.raw.write(data[:short_count])
            return short_count
        return self.raw.write(data)

    def close(self):
        self.raw.close()


def make_logs(sample, primary):
    logs = {}
    for name in ("SYSTEM.LOG1", "SYSTEM.LOG2"):
        primary.seek(0)
        logs[name] = RegistryLog.RegistryLog(primary, sample_path(sample, name))
    return logs


def eligible_names(logs):
    return [name for name, log in logs.items() if log.is_eligible_log()]


def starting_name(logs, eligible):
    if len(eligible) == 1:
        return eligible[0]
    if logs["SYSTEM.LOG1"].is_starting_log(logs["SYSTEM.LOG2"]):
        return "SYSTEM.LOG1"
    return "SYSTEM.LOG2"


def recover_sample(sample, atomic=False, primary=None, faulty=None):
    """Recover a fixture using the same eligibility/order rules as the demo."""
    if primary is None:
        primary = io.BytesIO(read_sample(sample, "SYSTEM"))
    logs = make_logs(sample, primary)
    eligible = eligible_names(logs)
    if not eligible:
        return primary, None, None, logs, eligible

    first_name = starting_name(logs, eligible)
    second_name = "SYSTEM.LOG2" if first_name == "SYSTEM.LOG1" else "SYSTEM.LOG1"
    kwargs = {"atomic": True} if atomic else {}
    sequence1 = logs[first_name].recover_hive(**kwargs)
    primary.seek(0)

    sequence2 = None
    if second_name in eligible and len(eligible) == 2:
        sequence2 = logs[second_name].recover_hive_continue(
            next32(sequence1), **kwargs
        )
    primary.seek(0)
    return primary, sequence1, sequence2, logs, eligible


class TestLegalRecovery(unittest.TestCase):
    def test_atomic_bytes_and_values_match_legacy_on_all_orders(self):
        for sample in FOUR_FIXTURES:
            with self.subTest(sample=sample):
                old_primary, old_s1, old_s2, _, old_eligible = recover_sample(
                    sample, atomic=False
                )
                new_primary, new_s1, new_s2, _, new_eligible = recover_sample(
                    sample, atomic=True
                )
                old_bytes = old_primary.getvalue()
                new_bytes = new_primary.getvalue()

                self.assertEqual(old_eligible, new_eligible)
                self.assertEqual((old_s1, old_s2), (new_s1, new_s2))
                self.assertEqual(old_bytes, new_bytes)
                self.assertEqual(GOLDEN_MD5[sample], md5(new_bytes))

                old_hive = Registry.Registry(io.BytesIO(old_bytes))
                new_hive = Registry.Registry(io.BytesIO(new_bytes))
                terminal = new_hive.root().find_key(
                    r"ControlSet001\Control\Terminal Server"
                ).value("fDenyTSConnections").value()
                old_terminal = old_hive.root().find_key(
                    r"ControlSet001\Control\Terminal Server"
                ).value("fDenyTSConnections").value()
                self.assertEqual(old_terminal, terminal)

                if sample.startswith("new_log_1"):
                    policy_key = r"ControlSet001\Control\ProductOptions"
                    old_policy = old_hive.root().find_key(policy_key).value(
                        "ProductPolicy"
                    ).raw_data()
                    new_policy = new_hive.root().find_key(policy_key).value(
                        "ProductPolicy"
                    ).raw_data()
                    self.assertEqual(old_policy, new_policy)
                    self.assertEqual(23712, len(new_policy))
                    self.assertEqual(0, terminal)
                else:
                    self.assertEqual(1, terminal)
                    for test_key in ("testAAAA", "testBBBB"):
                        self.assertIsNotNone(
                            new_hive.root().find_key(test_key)
                        )

    def test_reversed_file_names_do_not_control_order(self):
        normal, _, _, normal_logs, _ = recover_sample("new_log_1", atomic=True)
        reversed_, _, _, reversed_logs, _ = recover_sample(
            "new_log_1_reversed", atomic=True
        )
        self.assertEqual(normal.getvalue(), reversed_.getvalue())

        # The physical file names have swapped sequence spaces.
        self.assertEqual(178, normal_logs["SYSTEM.LOG1"].first_log_sequence())
        self.assertEqual(186, normal_logs["SYSTEM.LOG2"].first_log_sequence())
        self.assertEqual(186, reversed_logs["SYSTEM.LOG1"].first_log_sequence())
        self.assertEqual(178, reversed_logs["SYSTEM.LOG2"].first_log_sequence())

    def test_legacy_mode_still_updates_header_once_after_all_pages(self):
        sample = "new_log_2"
        primary = FaultyBytesIO(read_sample(sample, "SYSTEM"))
        log = RegistryLog.RegistryLog(
            primary, sample_path(sample, "SYSTEM.LOG1")
        )

        calls = []
        original_update = log.update_regf_header

        def spy(*args, **kwargs):
            calls.append(kwargs.get("atomic", False))
            return original_update(*args, **kwargs)

        log.update_regf_header = spy
        result = log.recover_hive()  # default: legacy behavior

        self.assertEqual(237, result)
        self.assertEqual([False], calls)
        self.assertEqual(GOLDEN_MD5[sample], md5(primary.getvalue()))

    def test_atomic_mode_updates_and_verifies_header_after_each_entry(self):
        sample = "new_log_2"
        primary = io.BytesIO(read_sample(sample, "SYSTEM"))
        log = RegistryLog.RegistryLog(
            primary, sample_path(sample, "SYSTEM.LOG1")
        )

        commits = []
        original_update = log.update_regf_header

        def observing_update(sequence, hbins_size, flags, atomic=False):
            self.assertTrue(atomic)
            result = original_update(sequence, hbins_size, flags, atomic=atomic)
            regf = log._primary_regf
            self.assertTrue(regf.validate_checksum())
            self.assertEqual(uint32(sequence), regf.hive_sequence1())
            self.assertEqual(uint32(sequence), regf.hive_sequence2())
            self.assertEqual(uint32(hbins_size), regf.hbins_size())
            self.assertEqual(uint32(flags), regf.hive_flags())
            commits.append((
                uint32(sequence),
                primary.tell(),
                log.stop_offset(),
            ))
            return result

        log.update_regf_header = observing_update
        result = log.recover_hive(atomic=True)

        self.assertEqual(237, result)
        self.assertEqual(32, len(commits))
        self.assertEqual(list(range(206, 238)), [item[0] for item in commits])
        self.assertTrue(log.atomic_recovery_complete())
        self.assertEqual(len(read_sample(sample, "SYSTEM.LOG1")), log.stop_offset())


class TestStrictPageValidation(unittest.TestCase):
    SAMPLE = "new_log_2"
    ENTRY_OFFSET = 0x200

    def setUp(self):
        self.primary_bytes = read_sample(self.SAMPLE, "SYSTEM")
        self.log_bytes = read_sample(self.SAMPLE, "SYSTEM.LOG1")
        self.assertTrue(
            RegistryParse.HvLEBlock(
                self.log_bytes, self.ENTRY_OFFSET, None
            ).validate_log_entry()
        )

    def mutated_entry(self, mutate):
        data = bytearray(self.log_bytes)
        mutate(data)
        return resign_hvle(bytes(data), self.ENTRY_OFFSET)

    def assert_rejected_before_writes(self, data, fragment):
        entry = RegistryParse.HvLEBlock(data, self.ENTRY_OFFSET, None)
        self.assertTrue(entry.hash_1() == entry.calculate_hash_1())
        self.assertTrue(entry.hash_2() == entry.calculate_hash_2())
        self.assertFalse(entry.validate_log_entry())
        self.assertIn(fragment, entry.validation_error())

        primary = FaultyBytesIO(self.primary_bytes)
        log = RegistryLog.RegistryLog(primary, io.BytesIO(data))
        result = log.recover_hive(atomic=True, strict=False)

        self.assertIsNone(result)
        self.assertEqual(0x200, log.stop_offset())
        self.assertEqual("invalid_log_entry", log.stop_reason())
        self.assertEqual(0, primary.write_calls)
        self.assertEqual(self.primary_bytes, primary.getvalue())

        with self.assertRaises(RegistryParse.ParseException):
            log.recover_hive(atomic=True, strict=True)
        # Strict retry also made no writes.
        self.assertEqual(0, primary.write_calls)

    def test_reference_table_beyond_entry_is_rejected(self):
        def mutate(buf):
            size = struct.unpack_from("<I", buf, self.ENTRY_OFFSET + 4)[0]
            count = (size - RegistryParse.LOG_ENTRY_SIZE_HEADER) // 8 + 1
            struct.pack_into("<I", buf, self.ENTRY_OFFSET + 0x14, count)

        data = self.mutated_entry(mutate)
        self.assert_rejected_before_writes(data, "reference table")

    def test_payload_running_into_next_entry_is_rejected(self):
        entry = RegistryParse.HvLEBlock(
            self.log_bytes, self.ENTRY_OFFSET, None
        )
        last_reference = self.ENTRY_OFFSET + 0x28 + 8 * (entry.dirty_pages_count() - 1)

        def mutate(buf):
            size_offset = last_reference + 4
            old_size = struct.unpack_from("<I", buf, size_offset)[0]
            struct.pack_into("<I", buf, size_offset, old_size + 0x1000)

        data = self.mutated_entry(mutate)
        self.assert_rejected_before_writes(data, "payload extends")

    def test_target_beyond_hbins_size_is_rejected(self):
        hbins_size = RegistryParse.HvLEBlock(
            self.log_bytes, self.ENTRY_OFFSET, None
        ).hbins_size()

        def mutate(buf):
            struct.pack_into(
                "<I", buf, self.ENTRY_OFFSET + 0x28, hbins_size - 1
            )

        data = self.mutated_entry(mutate)
        self.assert_rejected_before_writes(data, "hbins_size")

    def test_overlapping_target_ranges_are_rejected(self):
        def mutate(buf):
            # Reference 1 in this fixture targets 0x2000.
            struct.pack_into("<I", buf, self.ENTRY_OFFSET + 0x28, 0x2000)

        data = self.mutated_entry(mutate)
        self.assert_rejected_before_writes(data, "overlapping dirty pages")


class TestSequenceAndBoundary(unittest.TestCase):
    def test_bad_or_gapped_second_entry_keeps_first_commit(self):
        sample = "new_log_2"
        log_bytes = bytearray(read_sample(sample, "SYSTEM.LOG1"))
        primary_bytes = read_sample(sample, "SYSTEM")
        second_offset = 0xE0000

        # Independent complete state containing only sequence 206.
        prefix_log = bytes(log_bytes[:second_offset])
        prefix_primary = io.BytesIO(primary_bytes)
        prefix_log_object = RegistryLog.RegistryLog(
            prefix_primary, io.BytesIO(prefix_log)
        )
        self.assertEqual(206, prefix_log_object.recover_hive(atomic=True))
        prefix_state = prefix_primary.getvalue()

        # Case 1: wrong sequence number, hashes repaired.
        struct.pack_into("<I", log_bytes, second_offset + 0xC, 208)
        gapped_log = resign_hvle(bytes(log_bytes), second_offset)

        primary = FaultyBytesIO(primary_bytes)
        log = RegistryLog.RegistryLog(primary, io.BytesIO(gapped_log))
        result = log.recover_hive(atomic=True)

        self.assertEqual(206, result)
        self.assertEqual(206, log.last_committed_sequence())
        self.assertEqual(second_offset, log.stop_offset())
        self.assertEqual("sequence_gap", log.stop_reason())
        self.assertEqual(prefix_state, primary.getvalue())
        regf = RegistryParse.REGFBlock(primary.getvalue(), 0, False)
        self.assertTrue(regf.validate_checksum())
        self.assertEqual(206, regf.hive_sequence2())

        # Case 2: hash-bad payload in the same second entry.
        bad_log = bytearray(read_sample(sample, "SYSTEM.LOG1"))
        bad_log[second_offset + 0x100] ^= 0x01
        primary_bad = FaultyBytesIO(primary_bytes)
        bad = RegistryLog.RegistryLog(primary_bad, io.BytesIO(bytes(bad_log)))
        result_bad = bad.recover_hive(atomic=True)

        self.assertEqual(206, result_bad)
        self.assertEqual(second_offset, bad.stop_offset())
        self.assertEqual("invalid_log_entry", bad.stop_reason())
        self.assertEqual(prefix_state, primary_bad.getvalue())

    def test_continue_rejects_log_that_skips_committed_sequence(self):
        sample = "new_log_1"
        primary = io.BytesIO(read_sample(sample, "SYSTEM"))
        second_log = RegistryLog.RegistryLog(
            primary, sample_path(sample, "SYSTEM.LOG2")
        )

        # LOG2 starts at 186, but the untouched primary is still at 178/179.
        result = second_log.recover_hive_continue(186, atomic=True)
        self.assertIsNone(result)
        self.assertEqual(0x200, second_log.stop_offset())
        self.assertEqual("sequence_gap", second_log.stop_reason())
        self.assertEqual(178, second_log.last_committed_sequence())
        self.assertEqual(
            read_sample(sample, "SYSTEM"), primary.getvalue()
        )

    def test_32bit_wraparound_connects_two_logs(self):
        sample = "new_log_2"
        original_primary = read_sample(sample, "SYSTEM")
        original_log = read_sample(sample, "SYSTEM.LOG1")
        first_offset = 0x200
        second_offset = 0xE0000
        second_size = 0x7000

        wrapped_primary = rewrite_regf_header(
            original_primary, sequence=0xFFFFFFFF
        )

        log_a = bytearray(original_log[:second_offset])
        struct.pack_into("<I", log_a, first_offset + 0xC, 0xFFFFFFFF)
        log_a = resign_hvle(log_a, first_offset)
        log_a = rewrite_regf_header(log_a, sequence=0xFFFFFFFF)

        log_b = bytearray(rewrite_regf_header(
            original_log[:0x200], sequence=0
        ))
        log_b.extend(original_log[second_offset:second_offset + second_size])
        struct.pack_into("<I", log_b, 0x200 + 0xC, 0)
        log_b = resign_hvle(log_b, 0x200)

        primary = io.BytesIO(wrapped_primary)
        first = RegistryLog.RegistryLog(primary, io.BytesIO(log_a))
        self.assertEqual(0xFFFFFFFF, first.recover_hive(atomic=True))
        self.assertEqual(0xFFFFFFFF, first.last_committed_sequence())

        second = RegistryLog.RegistryLog(primary, io.BytesIO(log_b))
        self.assertTrue(second.is_eligible_log())
        self.assertEqual(0, second.recover_hive_continue(0, atomic=True))
        regf = RegistryParse.REGFBlock(primary.getvalue(), 0, False)
        self.assertTrue(regf.validate_checksum())
        self.assertEqual(0, regf.hive_sequence1())
        self.assertEqual(0, regf.hive_sequence2())


class TestWriteFailureAtomicity(unittest.TestCase):
    def assert_same_retry_as_fresh_object(
        self, sample, faulty, recovery_object, log_bytes, golden
    ):
        rolled_back = faulty.getvalue()

        # The one-shot fault is consumed; the same object retries from its
        # committed checkpoint, not from failed-entry local state.
        retry_result = recovery_object.recover_hive(atomic=True)
        self.assertIsNotNone(retry_result)
        same_object_bytes = faulty.getvalue()
        self.assertEqual(golden, md5(same_object_bytes))

        fresh_primary = io.BytesIO(rolled_back)
        fresh = RegistryLog.RegistryLog(fresh_primary, io.BytesIO(log_bytes))
        fresh.recover_hive(atomic=True)
        self.assertEqual(same_object_bytes, fresh_primary.getvalue())

    def test_first_page_and_header_faults_restore_original(self):
        sample = "new_log_2"
        primary_bytes = read_sample(sample, "SYSTEM")
        log_bytes = read_sample(sample, "SYSTEM.LOG1")
        golden = GOLDEN_MD5[sample]

        # First HvLE has 99 pages, so write 100 is its complete header write.
        scenarios = (
            (1, "exception"),
            (1, "short"),
            (100, "exception"),
            (100, "short"),
        )
        for fail_on, mode in scenarios:
            with self.subTest(fail_on=fail_on, mode=mode):
                faulty = FaultyBytesIO(primary_bytes, fail_on, mode)
                recovery = RegistryLog.RegistryLog(
                    faulty, io.BytesIO(log_bytes)
                )
                with self.assertRaises(OSError):
                    recovery.recover_hive(atomic=True)

                self.assertIsNone(recovery.rollback_error())
                self.assertEqual(1, faulty.failures)
                self.assertEqual(primary_bytes, faulty.getvalue())
                self.assertEqual(len(primary_bytes), len(faulty.getvalue()))
                self.assertEqual(206, recovery.last_committed_sequence())
                self.assertEqual(0x200, recovery.stop_offset())
                self.assertEqual("write_failure", recovery.stop_reason())

                self.assert_same_retry_as_fresh_object(
                    sample, faulty, recovery, log_bytes, golden
                )

    def test_later_entry_failure_keeps_previous_commit_and_repeats_page_undo(self):
        sample = "new_log_2"
        primary_bytes = read_sample(sample, "SYSTEM")
        log_bytes = read_sample(sample, "SYSTEM.LOG1")
        second_offset = 0xE0000

        prefix_primary = io.BytesIO(primary_bytes)
        prefix = RegistryLog.RegistryLog(
            prefix_primary, io.BytesIO(log_bytes[:second_offset])
        )
        self.assertEqual(206, prefix.recover_hive(atomic=True))
        committed_prefix = prefix_primary.getvalue()

        # Write 101 is the first page of sequence 207; write 107 is its
        # header after six page writes.  Target offset 0 is rewritten by both
        # entries, so this also exercises undo of a repeated/overwritten page.
        for fail_on, mode in ((101, "exception"), (107, "short")):
            with self.subTest(fail_on=fail_on, mode=mode):
                faulty = FaultyBytesIO(primary_bytes, fail_on, mode)
                recovery = RegistryLog.RegistryLog(
                    faulty, io.BytesIO(log_bytes)
                )
                with self.assertRaises(OSError):
                    recovery.recover_hive(atomic=True)

                self.assertIsNone(recovery.rollback_error())
                self.assertEqual(committed_prefix, faulty.getvalue())
                self.assertEqual(206, recovery.last_committed_sequence())
                self.assertEqual(second_offset, recovery.stop_offset())

                rolled_back = faulty.getvalue()
                self.assertEqual(237, recovery.recover_hive(atomic=True))
                final_same_object = faulty.getvalue()
                self.assertEqual(
                    GOLDEN_MD5[sample], md5(final_same_object)
                )

                fresh_primary = io.BytesIO(rolled_back)
                fresh = RegistryLog.RegistryLog(
                    fresh_primary, io.BytesIO(log_bytes)
                )
                self.assertEqual(237, fresh.recover_hive(atomic=True))
                self.assertEqual(
                    final_same_object, fresh_primary.getvalue()
                )

    def test_short_extending_write_restores_exact_file_length(self):
        primary_bytes = read_sample("new_log_2", "SYSTEM")
        log_bytes = read_sample("new_log_2", "SYSTEM.LOG1")
        header_only_primary = primary_bytes[:0x200]

        faulty = FaultyBytesIO(header_only_primary, 1, "short")
        recovery = RegistryLog.RegistryLog(faulty, io.BytesIO(log_bytes))

        with self.assertRaises(OSError):
            recovery.recover_hive(atomic=True)

        self.assertEqual(0x200, len(faulty.getvalue()))
        self.assertEqual(header_only_primary, faulty.getvalue())

    def test_one_shot_fault_on_real_file_is_rolled_back_and_can_retry(self):
        temp_dir = tempfile.mkdtemp(prefix="atomic-registry-test-")
        self.addCleanup(shutil.rmtree, temp_dir, ignore_errors=True)
        primary_path = os.path.join(temp_dir, "SYSTEM")
        shutil.copyfile(sample_path("new_log_2", "SYSTEM"), primary_path)
        log_bytes = read_sample("new_log_2", "SYSTEM.LOG1")
        golden = read_sample("new_log_2", "SYSTEM")

        faulty = FaultyFile(primary_path, fail_on=1, mode="exception")
        try:
            recovery = RegistryLog.RegistryLog(faulty, io.BytesIO(log_bytes))
            with self.assertRaises(OSError):
                recovery.recover_hive(atomic=True)
            self.assertIsNone(recovery.rollback_error())
        finally:
            faulty.close()

        with open(primary_path, "rb") as handle:
            self.assertEqual(golden, handle.read())

        faulty = FaultyFile(primary_path, fail_on=None)
        try:
            recovery = RegistryLog.RegistryLog(faulty, io.BytesIO(log_bytes))
            self.assertEqual(237, recovery.recover_hive(atomic=True))
            faulty.flush()
        finally:
            faulty.close()

        with open(primary_path, "rb") as handle:
            self.assertEqual(
                GOLDEN_MD5["new_log_2"], md5(handle.read())
            )

    def test_first_write_failure_and_retry_on_every_fixture(self):
        for sample in FOUR_FIXTURES:
            with self.subTest(sample=sample):
                primary_bytes = read_sample(sample, "SYSTEM")
                faulty = FaultyBytesIO(primary_bytes, fail_on=1)
                logs = make_logs(sample, faulty)
                eligible = eligible_names(logs)
                first_name = starting_name(logs, eligible)
                second_name = (
                    "SYSTEM.LOG2"
                    if first_name == "SYSTEM.LOG1"
                    else "SYSTEM.LOG1"
                )

                with self.assertRaises(OSError):
                    logs[first_name].recover_hive(atomic=True)
                self.assertEqual(primary_bytes, faulty.getvalue())

                sequence = logs[first_name].recover_hive(atomic=True)
                self.assertIsNotNone(sequence)
                if len(eligible) == 2:
                    logs[second_name].recover_hive_continue(
                        next32(sequence), atomic=True
                    )
                self.assertEqual(GOLDEN_MD5[sample], md5(faulty.getvalue()))

    def test_invalid_primary_checksum_is_not_atomic_candidate(self):
        primary = bytearray(read_sample("new_log_2", "SYSTEM"))
        primary[0x100] ^= 0xFF  # Covered by the REGF checksum.
        primary = bytes(primary)
        self.assertFalse(
            RegistryParse.REGFBlock(primary, 0, False).validate_checksum()
        )
        file_primary = FaultyBytesIO(primary)
        log = RegistryLog.RegistryLog(
            file_primary, io.BytesIO(read_sample("new_log_2", "SYSTEM.LOG1"))
        )
        with self.assertRaises(RegistryParse.NotSupportedException):
            log.recover_hive(atomic=True)
        self.assertEqual(0, file_primary.write_calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
