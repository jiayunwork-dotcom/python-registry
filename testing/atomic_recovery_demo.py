#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Terminal demonstration for per-HvLE atomic Registry recovery.

Run isolated against the untrusted fixtures with:

    python3 -I testing/atomic_recovery_demo.py

The script uses only in-memory file objects and therefore creates no temporary
recovery material.  It exits non-zero if any demonstrated invariant fails.
"""

from __future__ import print_function

import hashlib
import io
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from Registry import Registry, RegistryLog, RegistryParse

SAMPLE_ROOT = os.path.join(ROOT, "testing", "reg_samples")
SAMPLES = (
    "new_log_1",
    "new_log_1_reversed",
    "new_log_2",
    "new_log_2_reversed",
)
GOLDEN = {
    "new_log_1": "c0c1a69518ea848eb5f416cc4d00ed28",
    "new_log_1_reversed": "c0c1a69518ea848eb5f416cc4d00ed28",
    "new_log_2": "66639cf93ae484945cb14830c39de971",
    "new_log_2_reversed": "66639cf93ae484945cb14830c39de971",
}


def md5(data):
    if hasattr(data, "getvalue"):
        data = data.getvalue()
    return hashlib.md5(data).hexdigest()


def read_fixture(sample, filename):
    with open(os.path.join(SAMPLE_ROOT, sample, filename), "rb") as handle:
        return handle.read()


def next32(value):
    return RegistryLog._next_uint32(value)


class FaultyBytesIO(io.BytesIO):
    def __init__(self, data, fail_on=None, mode="exception"):
        super(FaultyBytesIO, self).__init__(data)
        self.fail_on = fail_on
        self.mode = mode
        self.write_calls = 0
        self.failures = 0

    def write(self, data):
        self.write_calls += 1
        if self.fail_on == self.write_calls and self.failures == 0:
            self.failures += 1
            if self.mode == "exception":
                raise OSError("one-shot injected write exception")
            count = max(1, len(data) // 2)
            super(FaultyBytesIO, self).write(data[:count])
            return count
        return super(FaultyBytesIO, self).write(data)


def make_logs(sample, primary):
    logs = {}
    for name in ("SYSTEM.LOG1", "SYSTEM.LOG2"):
        primary.seek(0)
        logs[name] = RegistryLog.RegistryLog(
            primary, os.path.join(SAMPLE_ROOT, sample, name)
        )
    return logs


def recover(sample, atomic, primary=None):
    if primary is None:
        primary = io.BytesIO(read_fixture(sample, "SYSTEM"))
    logs = make_logs(sample, primary)
    eligible = [name for name, log in logs.items() if log.is_eligible_log()]
    if not eligible:
        return primary, None, None, logs

    if len(eligible) == 2:
        first = "SYSTEM.LOG1" if logs["SYSTEM.LOG1"].is_starting_log(logs["SYSTEM.LOG2"]) else "SYSTEM.LOG2"
    else:
        first = eligible[0]
    second = "SYSTEM.LOG2" if first == "SYSTEM.LOG1" else "SYSTEM.LOG1"
    kwargs = {"atomic": True} if atomic else {}
    seq1 = logs[first].recover_hive(**kwargs)
    seq2 = None
    if len(eligible) == 2:
        seq2 = logs[second].recover_hive_continue(next32(seq1), **kwargs)
    primary.seek(0)
    return primary, seq1, seq2, logs


def resign_hvle(buf, offset):
    result = bytearray(buf)
    entry = RegistryParse.HvLEBlock(bytes(result), offset, None)
    result[offset + 0x18:offset + 0x20] = struct.pack("<Q", entry.calculate_hash_1())
    entry = RegistryParse.HvLEBlock(bytes(result), offset, None)
    result[offset + 0x20:offset + 0x28] = struct.pack("<Q", entry.calculate_hash_2())
    return bytes(result)


def rewrite_regf_sequence(buf, sequence):
    result = bytearray(buf)
    sequence = RegistryLog._uint32(sequence)
    result[4:12] = struct.pack("<II", sequence, sequence)
    checksum = RegistryParse.REGFBlock(bytes(result), 0, False).calculate_checksum()
    result[0x1FC:0x200] = struct.pack("<I", checksum)
    return bytes(result)


def heading(title):
    print("\n=== " + title + " ===")


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("  OK - " + message)


def demo_legal():
    heading("1/8 Legal fixtures and reversed filename layouts")
    for sample in SAMPLES:
        old, old1, old2, _ = recover(sample, False)
        atomic, new1, new2, _ = recover(sample, True)
        check(old.getvalue() == atomic.getvalue(),
              "%s: atomic bytes equal legacy bytes" % sample)
        check(md5(atomic) == GOLDEN[sample],
              "%s: golden MD5 %s" % (sample, GOLDEN[sample]))
        check((old1, old2) == (new1, new2),
              "%s: sequences %s/%s" % (sample, new1, new2))

    hive = Registry.Registry(io.BytesIO(recover("new_log_2", True)[0].getvalue()))
    value = hive.root().find_key(
        r"ControlSet001\Control\Terminal Server"
    ).value("fDenyTSConnections").value()
    check(value == 1, "new_log_2 parsed fDenyTSConnections=1")
    for test_key in ("testAAAA", "testBBBB"):
        check(hive.root().find_key(test_key) is not None,
              "new_log_2 recovered key " + test_key)


def demo_validation():
    heading("2/8 Hash-correct page-table/payload rejection before writes")
    sample = "new_log_2"
    offset = 0x200
    original_log = read_fixture(sample, "SYSTEM.LOG1")
    primary_bytes = read_fixture(sample, "SYSTEM")
    size = RegistryParse.HvLEBlock(original_log, offset, None).size()
    count = RegistryParse.HvLEBlock(original_log, offset, None).dirty_pages_count()
    last_ref = offset + 0x28 + 8 * (count - 1)

    mutations = []

    buf = bytearray(original_log)
    struct.pack_into("<I", buf, offset + 0x14, (size - 40) // 8 + 1)
    mutations.append(("page table outside HvLE", resign_hvle(buf, offset)))

    buf = bytearray(original_log)
    struct.pack_into("<I", buf, last_ref + 4,
                     struct.unpack_from("<I", buf, last_ref + 4)[0] + 0x1000)
    mutations.append(("payload borrows next entry", resign_hvle(buf, offset)))

    hbins = RegistryParse.HvLEBlock(original_log, offset, None).hbins_size()
    buf = bytearray(original_log)
    struct.pack_into("<I", buf, offset + 0x28, hbins - 1)
    mutations.append(("target past hbins_size", resign_hvle(buf, offset)))

    buf = bytearray(original_log)
    struct.pack_into("<I", buf, offset + 0x28, 0x2000)
    mutations.append(("overlapping same-entry pages", resign_hvle(buf, offset)))

    for label, mutated in mutations:
        entry = RegistryParse.HvLEBlock(mutated, offset, None)
        check(entry.hash_1() == entry.calculate_hash_1() and
              entry.hash_2() == entry.calculate_hash_2(),
              label + ": Marvin hashes repaired/correct")
        check(not entry.validate_log_entry(),
              label + ": RegistryParse rejects -> " + entry.validation_error())

        primary = FaultyBytesIO(primary_bytes)
        log = RegistryLog.RegistryLog(primary, io.BytesIO(mutated))
        result = log.recover_hive(atomic=True)
        check(result is None and primary.write_calls == 0 and
              primary.getvalue() == primary_bytes,
              label + ": zero primary writes; stop=0x%x" % log.stop_offset())


def demo_continuity():
    heading("3/8 Consecutive commits, gaps, and 32-bit sequence wrap")
    sample = "new_log_1"
    primary = io.BytesIO(read_fixture(sample, "SYSTEM"))
    log2 = RegistryLog.RegistryLog(primary, os.path.join(SAMPLE_ROOT, sample, "SYSTEM.LOG2"))
    result = log2.recover_hive_continue(186, atomic=True)
    check(result is None and log2.stop_reason() == "sequence_gap",
          "LOG2 seq186 cannot continue untouched primary seq178")
    check(log2.stop_offset() == 0x200,
          "gap stop offset=0x200; durable seq=%u" % log2.last_committed_sequence())

    sample = "new_log_2"
    log_bytes = bytearray(read_fixture(sample, "SYSTEM.LOG1"))
    second_offset = 0xE0000
    struct.pack_into("<I", log_bytes, second_offset + 0xC, 208)
    gapped = resign_hvle(log_bytes, second_offset)
    primary = io.BytesIO(read_fixture(sample, "SYSTEM"))
    log = RegistryLog.RegistryLog(primary, io.BytesIO(gapped))
    result = log.recover_hive(atomic=True)
    check(result == 206 and log.stop_offset() == second_offset,
          "seq206 retained; altered second entry stops at 0xE0000")

    original_log = read_fixture(sample, "SYSTEM.LOG1")
    wrapped_primary = rewrite_regf_sequence(read_fixture(sample, "SYSTEM"), 0xFFFFFFFF)
    log_a = bytearray(original_log[:second_offset])
    struct.pack_into("<I", log_a, 0x20C, 0xFFFFFFFF)
    log_a = resign_hvle(log_a, 0x200)
    log_a = rewrite_regf_sequence(log_a, 0xFFFFFFFF)

    log_b = bytearray(rewrite_regf_sequence(original_log[:0x200], 0))
    log_b.extend(original_log[second_offset:second_offset + 0x7000])
    struct.pack_into("<I", log_b, 0x20C, 0)
    log_b = resign_hvle(log_b, 0x200)

    primary = io.BytesIO(wrapped_primary)
    first = RegistryLog.RegistryLog(primary, io.BytesIO(log_a))
    check(first.recover_hive(atomic=True) == 0xFFFFFFFF,
          "wrapped first sequence FFFFFFFF commits")
    second = RegistryLog.RegistryLog(primary, io.BytesIO(log_b))
    check(second.recover_hive_continue(0, atomic=True) == 0,
          "second log first HvLE seq0 follows FFFFFFFF modulo 2**32")


def demo_header_boundary():
    heading("4/8 Shared validation/replay/header commit boundary")
    sample = "new_log_2"
    primary = io.BytesIO(read_fixture(sample, "SYSTEM"))
    log = RegistryLog.RegistryLog(primary, os.path.join(SAMPLE_ROOT, sample, "SYSTEM.LOG1"))
    observed = []
    original_update = log.update_regf_header

    def observe(sequence, hbins_size, flags, atomic=False):
        result = original_update(sequence, hbins_size, flags, atomic=atomic)
        regf = log._primary_regf
        if not (regf.validate_checksum() and
                regf.hive_sequence1() == regf.hive_sequence2() == sequence and
                regf.hbins_size() == hbins_size and
                regf.hive_flags() == flags):
            raise AssertionError("header/payload boundary mismatch")
        observed.append(sequence)
        return result

    log.update_regf_header = observe
    result = log.recover_hive(atomic=True)
    check(result == 237 and observed == list(range(206, 238)),
          "32 HvLE commits, each with matching seq/hbins/flags/checksum")


def demo_faults_and_retry():
    heading("5-6/8 One-shot faults, rollback, status queries, and retry")
    sample = "new_log_2"
    primary_bytes = read_fixture(sample, "SYSTEM")
    log_bytes = read_fixture(sample, "SYSTEM.LOG1")

    for fail_on, mode in ((1, "exception"), (1, "short"), (100, "short")):
        faulty = FaultyBytesIO(primary_bytes, fail_on, mode)
        log = RegistryLog.RegistryLog(faulty, io.BytesIO(log_bytes))
        try:
            log.recover_hive(atomic=True)
            raise AssertionError("fault did not trigger")
        except OSError as exc:
            rolled = faulty.getvalue()
            check(log.rollback_error() is None and rolled == primary_bytes,
                  "%s fault on write %d rolled back exact bytes (%s)"
                  % (mode, fail_on, exc))
            check(log.last_committed_sequence() == 206 and log.stop_offset() == 0x200,
                  "query -> committed=206 stop=0x200 reason=%s" % log.stop_reason())

        rolled_state = faulty.getvalue()
        same_result = log.recover_hive(atomic=True)
        same_bytes = faulty.getvalue()

        fresh_primary = io.BytesIO(rolled_state)
        fresh = RegistryLog.RegistryLog(fresh_primary, io.BytesIO(log_bytes))
        fresh_result = fresh.recover_hive(atomic=True)
        check(same_result == fresh_result == 237 and
              same_bytes == fresh_primary.getvalue() and
              md5(same_bytes) == GOLDEN[sample],
              "same-object retry equals fresh object recovery")


def demo_legacy():
    heading("8/8 Default mode remains legacy whole-log replay")
    sample = "new_log_2"
    primary = FaultyBytesIO(read_fixture(sample, "SYSTEM"))
    log = RegistryLog.RegistryLog(primary, os.path.join(SAMPLE_ROOT, sample, "SYSTEM.LOG1"))
    calls = []
    original = log.update_regf_header

    def spy(*args, **kwargs):
        calls.append(kwargs.get("atomic", False))
        return original(*args, **kwargs)

    log.update_regf_header = spy
    result = log.recover_hive()
    check(result == 237 and calls == [False],
          "default recover_hive still writes all pages then one REGF header")
    check(md5(primary) == GOLDEN[sample], "legacy golden bytes unchanged")


def demo_design_notes():
    heading("7/8 Undo journal and write-cost design")
    print("  - Undo: in-memory old bytes for one HvLE's disjoint target intervals")
    print("    plus one 512-byte REGF header image.")
    print("  - Memory: O(dirty bytes referenced by the current HvLE + 512),")
    print("    never O(full hive); no temp file is created.")
    print("  - Same-entry overlaps are rejected. Across entries, repeated pages")
    print("    are ordinary overwrite commits; the next journal saves their current")
    print("    pre-entry bytes, so rollback restores the previous committed version.")
    print("  - Writes: N page writes + one combined 512-byte header write per entry;")
    print("    a failed entry additionally performs at most N old-page restorations,")
    print("    one header restoration, and one truncate to the original length.")
    print("  - No temporary recovery material remains after commit/rollback.")


def main():
    demo_legal()
    demo_validation()
    demo_continuity()
    demo_header_boundary()
    demo_faults_and_retry()
    demo_design_notes()
    demo_legacy()
    heading("Demo complete")
    print("Run the automated coverage with:")
    print("  python3 -I /workspace/tests/test_atomic_recovery.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
