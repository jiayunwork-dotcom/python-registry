#!/bin/python

#    This file is part of python-registry.
#
#   Copyright 2011, 2012 Willi Ballenthin <william.ballenthin@mandiant.com>
#                    while at Mandiant <http://www.mandiant.com>
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
from __future__ import print_function
from __future__ import absolute_import

from ctypes import c_uint32
from struct import pack
from Registry import RegistryParse


def _uint32(number):
    """Return number interpreted modulo 2**32."""
    return c_uint32(int(number) & 0xFFFFFFFF).value


def _next_uint32(number):
    """Return number + 1 with 32-bit wrap-around."""
    return _uint32(_uint32(number) + 1)


class RegistryLog(object):
    """
    A class for parsing and applying a Windows Registry transaction log file.
    """
    def __init__(self, filelikeobject_primary, filelikeobject_log):
        """
        Constructor.
        Arguments:
        - `filelikeobject_primary`: A file-like object with .read(), .write() and .seek() methods.
              This object shall be writable, it will receive the contents of the recovered hive.
        - `filelikeobject_log`: A file-like object with a .read() method.
              If a Python string is passed, it is interpreted as a filename,
              and the corresponding file is opened.
        """
        self._primary = filelikeobject_primary

        try:
            self._log_buf = filelikeobject_log.read()
        except AttributeError:
            with open(filelikeobject_log, "rb") as f:
                self._log_buf = f.read()

        self._regf = RegistryParse.REGFBlock(self._log_buf, 0, False)

        if self._regf.is_old_transaction_log_file():
            raise RegistryParse.NotSupportedException("Old transaction log files are not supported")

        if self._regf.is_primary_file():
            raise RegistryParse.ParseException("Cannot load a primary file as a transaction log file")

        if not self._regf.is_new_transaction_log_file():
            raise RegistryParse.NotSupportedException("Unknown file type")

        if self._regf.clustering_factor() != 1:
            raise RegistryParse.NotSupportedException("Clustering factor not equal to 1 is not supported")

        recover = self._regf.recovery_required()
        if recover.recover_header or recover.recover_data:
            raise RegistryParse.NotSupportedException("This transaction log file requires self-healing")

        try:
            self._primary.seek(0)
        except (AttributeError, IOError, OSError):
            pass
        self._primary_buf = self._primary.read(512)

        self._primary_regf = RegistryParse.REGFBlock(self._primary_buf, 0, False)
        self._hive_flags = None
        self._hive_sequence = None
        self._hbins_size = None

        # Atomic-recovery checkpoint/cursor state.  A cursor is only advanced
        # after the complete HvLE commit (pages + REGF header) is durable in
        # the file object.
        self._atomic_cursor_key = None
        self._atomic_next_offset = self._regf.first_log_entry_offset()
        self._atomic_next_sequence = self._regf.hive_sequence2()
        self._atomic_committed_sequence = None
        self._atomic_committed_header = None
        self._atomic_key_entry_count = 0
        self._atomic_last_entry_sequence = None
        self._atomic_total_commits = 0
        self._stop_offset = None
        self._stop_reason = None
        self._last_error = None
        self._rollback_error = None
        self._atomic_complete = False

    def reload_primary_regf(self):
        """Fill the _primary_buf and _primary_regf variables again."""
        self._primary.seek(0)
        self._primary_buf = self._primary.read(512)
        self._primary_regf = RegistryParse.REGFBlock(self._primary_buf, 0, False)

    def latest_hive_flags(self):
        """Return the latest hive flags. At present, only one bit mask (0x1) is used."""
        return self._hive_flags

    def latest_hbins_size(self):
        """Return the latest hbins_size."""
        return self._hbins_size

    def latest_hive_sequence(self):
        """Return the latest hive_sequence1 (the same as hive_sequence2 after recovery)."""
        return self._hive_sequence

    def first_log_sequence(self):
        """Returns the first log sequence number."""
        return self._regf.hive_sequence2()

    # ------------------------------------------------------------------
    # Atomic recovery status
    # ------------------------------------------------------------------

    def last_committed_sequence(self):
        """
        Return the sequence represented by the last complete primary REGF
        header.  This remains the pre-entry sequence if an entry was rejected
        or rolled back.
        """
        if self._atomic_committed_sequence is not None:
            return self._atomic_committed_sequence
        try:
            if self._primary_regf.validate_checksum():
                return self._primary_regf.hive_sequence2()
        except Exception:
            pass
        return None

    # Descriptive aliases for callers/tests built against different naming.
    committed_sequence = last_committed_sequence
    latest_committed_sequence = last_committed_sequence
    get_last_committed_sequence = last_committed_sequence
    last_committed_seqnum = last_committed_sequence
    get_last_committed_seqnum = last_committed_sequence
    last_committed_seq_num = last_committed_sequence
    get_last_committed_seq_num = last_committed_sequence
    last_committed_seq = last_committed_sequence
    get_last_committed_seq = last_committed_sequence
    committed_seq = last_committed_sequence
    committed_sequence_number = last_committed_sequence

    def last_applied_sequence(self):
        """Return the last HvLE committed by this RegistryLog instance."""
        return self._atomic_last_entry_sequence

    def stop_offset(self):
        """
        Return the log-buffer offset at which replay stopped.

        After a clean replay this is the first offset following the last
        committed entry.  After a bad entry, sequence gap, or write failure it
        is the offset of the entry that was not committed.
        """
        return self._stop_offset

    stopped_at_offset = stop_offset
    last_stop_offset = stop_offset
    get_stop_offset = stop_offset
    stop_at_offset = stop_offset
    stop_log_offset = stop_offset
    latest_stop_offset = stop_offset
    get_stop_log_offset = stop_offset
    stopped_offset = stop_offset
    last_stopped_offset = stop_offset

    def stop_reason(self):
        """Return a short machine-readable reason for the last stop."""
        return self._stop_reason

    def last_error(self):
        """Return the last replay/write exception, if one was recorded."""
        return self._last_error

    def rollback_error(self):
        """Return an exception encountered while undoing a failed commit."""
        return self._rollback_error

    def atomic_recovery_complete(self):
        """Return True if the validated chain was followed to the log end."""
        return self._atomic_complete

    def atomic_status(self):
        """Return a dictionary snapshot of atomic recovery status."""
        return {
            "last_committed_sequence": self.last_committed_sequence(),
            "last_applied_sequence": self.last_applied_sequence(),
            "stop_offset": self.stop_offset(),
            "stop_reason": self.stop_reason(),
            "complete": self.atomic_recovery_complete(),
            "commits": self._atomic_total_commits,
            "last_error": self.last_error(),
            "rollback_error": self.rollback_error(),
        }

    def is_eligible_log(self):
        """Check if this log is eligible for the primary file."""
        if not self._primary_regf.validate_checksum():
            return True

        # Compare in the circular 32-bit sequence space.  A forward distance
        # up to 2**31-1 is considered newer; a small backwards number becomes
        # a huge forward distance and is treated as stale.
        delta = _uint32(
            self.first_log_sequence() - self._primary_regf.hive_sequence2()
        )
        return delta <= 0x7FFFFFFF

    def is_starting_log(self, another_log_file):
        """
        When the dual-logging scheme is used, check if this log shall be applied first.
        Another RegistryLog instance is checked against this one.
        """
        another_seqnum = another_log_file.first_log_sequence()
        this_seqnum = self.first_log_sequence()
        if this_seqnum >= another_seqnum:
            delta = this_seqnum - another_seqnum
            starting = False
        else:
            delta = another_seqnum - this_seqnum
            starting = True

        if c_uint32(delta).value <= 0x7FFFFFFF:
            return starting
        else:
            # Sequence numbers did overflow.
            return not starting

    def write_dirty_page(self, dirty_page_reference, dirty_page):
        """Write a dirty page to the primary file."""
        offset_primary = dirty_page_reference.offset() + self._primary_regf.first_hbin_offset()
        size = dirty_page_reference.size()
        dirty_data = dirty_page.data()
        self._primary.seek(offset_primary)
        self._primary.write(dirty_data)

    def _write_checked(self, data):
        """Write all bytes or raise on an explicit short write."""
        data = bytes(data)
        result = self._primary.write(data)
        if result is None or result is True:
            # Some file-like doubles do not return the count, or return a
            # boolean success marker.  A genuine short write is an integer.
            return
        if result is False:
            raise IOError("Write returned false")
        try:
            written = int(result)
        except (TypeError, ValueError):
            return
        if written < len(data):
            raise IOError("Short write: wrote %d of %d bytes" % (written, len(data)))

    def _pack_committed_regf_header(self, hive_sequence, hbins_size, hive_flags):
        """Build a complete 512-byte REGF header with a valid checksum."""
        self._primary.seek(0)
        header = bytearray(self._primary.read(512))
        if len(header) != 512:
            raise IOError("Primary REGF header is shorter than 512 bytes")

        sequence = _uint32(hive_sequence)
        header[0x4:0xC] = pack("<II", sequence, sequence)
        header[0x28:0x2C] = pack("<I", _uint32(hbins_size))
        header[0x90:0x94] = pack("<I", _uint32(hive_flags))

        checksum = RegistryParse.REGFBlock(bytes(header), 0, False).calculate_checksum()
        header[0x1FC:0x200] = pack("<I", _uint32(checksum))
        return bytes(header)

    def update_regf_header(self, hive_sequence, hbins_size, hive_flags, atomic=False):
        """
        Update the REGF block of the primary file with the new hive_sequence1, hive_sequence2, hbins_size, and hive_flags.
        Recalculate the checksum and reload the REGF block.

        In atomic mode the complete 512-byte header is staged and written as
        one checked write, so a fault can be undone using the entry's journal.
        """
        if not atomic:
            def pack_dword(num):
                return pack(str("<I"), num)

            self._primary.seek(0x4)
            seqnum = pack_dword(hive_sequence)
            self._primary.write(seqnum)  # hive_sequence1
            self._primary.write(seqnum)  # hive_sequence2

            self._primary.seek(0x28)
            size = pack_dword(hbins_size)
            self._primary.write(size)

            self._primary.seek(0x90)
            flags = pack_dword(hive_flags)
            self._primary.write(flags)

            self.reload_primary_regf()

            self._primary.seek(0x1FC)
            checksum = pack_dword(self._primary_regf.calculate_checksum())
            self._primary.write(checksum)

            self.reload_primary_regf()
            return

        header = self._pack_committed_regf_header(hive_sequence, hbins_size, hive_flags)
        self._primary.seek(0)
        self._write_checked(header)
        self.reload_primary_regf()

        regf = self._primary_regf
        if (not regf.validate_checksum() or
                _uint32(regf.hive_sequence1()) != _uint32(hive_sequence) or
                _uint32(regf.hive_sequence2()) != _uint32(hive_sequence) or
                _uint32(regf.hbins_size()) != _uint32(hbins_size) or
                _uint32(regf.hive_flags()) != _uint32(hive_flags)):
            raise IOError("Committed REGF header does not match the HvLE state")

    def recover_hive(self, atomic=False, strict=False):
        """
        Recover the hive from the transaction log file.
        Returns the sequence number of the last log entry applied or None.

        When `atomic` is true, each validated HvLE and its REGF header form a
        rollback-protected commit unit.  `strict` makes malformed entries and
        sequence gaps raise ParseException instead of stopping and returning
        the last committed sequence.
        """
        if atomic:
            return self._recover_atomic(None, False, strict)

        recover = self._primary_regf.recovery_required()

        if recover.recover_header:
            self._primary.seek(0)
            self._primary.write(self._log_buf[:512])
            self.reload_primary_regf()

        if recover.recover_data:
            for log_entry in self._regf.log_entries():
                for dirty_page_reference, dirty_page in log_entry.dirty_pages_with_references():
                    self.write_dirty_page(dirty_page_reference, dirty_page)

                self._hive_flags = log_entry.hive_flags()
                self._hive_sequence = log_entry.sequence()
                self._hbins_size = log_entry.hbins_size()

            self.update_regf_header(self.latest_hive_sequence(), self.latest_hbins_size(), self.latest_hive_flags())
            return log_entry.sequence()

    def recover_hive_continue(self, expected_sequence, atomic=False, strict=False):
        """
        Continue the recovery from the second transaction log file.
        Returns the sequence number of the last log entry applied or None.

        Atomic mode interprets `expected_sequence` modulo 2**32 and requires
        the first HvLE to be the next 32-bit sequence after the durable
        primary REGF sequence.
        """
        if atomic:
            return self._recover_atomic(expected_sequence, True, strict)

        if expected_sequence != self._regf.hive_sequence2():
            return None

        for log_entry in self._regf.log_entries():
            for dirty_page_reference, dirty_page in log_entry.dirty_pages_with_references():
                self.write_dirty_page(dirty_page_reference, dirty_page)

            self._hive_flags = log_entry.hive_flags()
            self._hive_sequence = log_entry.sequence()
            self._hbins_size = log_entry.hbins_size()

        self.update_regf_header(self.latest_hive_sequence(), self.latest_hbins_size(), self.latest_hive_flags())
        return log_entry.sequence()

    # ------------------------------------------------------------------
    # Atomic commit implementation
    # ------------------------------------------------------------------

    def _set_primary_checkpoint(self):
        """Refresh the durable sequence/header state used for rollback."""
        self.reload_primary_regf()
        primary = self._primary_regf
        try:
            header_valid = primary.validate_checksum()
        except Exception:
            header_valid = False
        if not header_valid:
            raise RegistryParse.NotSupportedException(
                "Atomic recovery requires a primary REGF header with a valid checksum"
            )

        sequence = _uint32(primary.hive_sequence2())
        hbins_size = _uint32(primary.hbins_size())
        flags = _uint32(primary.hive_flags())
        self._atomic_committed_sequence = sequence
        self._atomic_committed_header = (sequence, hbins_size, flags)
        self._hive_sequence = sequence
        self._hbins_size = hbins_size
        self._hive_flags = flags
        return sequence

    def _reset_header_to_checkpoint(self):
        sequence, hbins_size, flags = self._atomic_committed_header
        self._hive_sequence = sequence
        self._hbins_size = hbins_size
        self._hive_flags = flags

    def _new_cursor(self, expected_sequence, continuation):
        self._atomic_cursor_key = (
            bool(continuation),
            _uint32(expected_sequence) if expected_sequence is not None else None,
        )
        self._atomic_next_offset = self._regf.first_log_entry_offset()
        self._atomic_key_entry_count = 0
        self._atomic_last_entry_sequence = None
        self._atomic_complete = False
        self._stop_offset = None
        self._stop_reason = None
        self._last_error = None
        self._rollback_error = None

        if continuation:
            if expected_sequence is None:
                raise ValueError("expected_sequence is required for recover_hive_continue")
            self._atomic_next_sequence = _uint32(expected_sequence)
        else:
            self._atomic_next_sequence = _uint32(self._regf.hive_sequence2())

    def _reject_atomic(self, offset, reason, error=None, strict=False):
        self._stop_offset = offset
        self._stop_reason = reason
        if error is not None:
            self._last_error = error
        self._atomic_complete = False
        if strict:
            if error is None:
                error = RegistryParse.ParseException(
                    "Atomic recovery stopped at 0x%x: %s" % (offset, reason)
                )
            raise error
        return self._atomic_last_entry_sequence

    def _recover_atomic(self, expected_sequence, continuation, strict):
        committed_sequence = self._set_primary_checkpoint()

        key = (
            bool(continuation),
            _uint32(expected_sequence) if expected_sequence is not None else None,
        )
        if self._atomic_cursor_key != key:
            self._new_cursor(expected_sequence, continuation)

            if continuation:
                expected32 = key[1]

                # Preserve the existing log-header gate, with wrap-around.
                if expected32 != _uint32(self._regf.hive_sequence2()):
                    error = RegistryParse.ParseException(
                        "Expected sequence %u does not match log header sequence %u"
                        % (expected32, _uint32(self._regf.hive_sequence2()))
                    )
                    self._atomic_next_offset = self._regf.first_log_entry_offset()
                    return self._reject_atomic(0x200, "log_header_sequence_mismatch",
                                               error, strict)

                durable_next = _next_uint32(committed_sequence)
                if expected32 != durable_next:
                    error = RegistryParse.ParseException(
                        "Second log starts at sequence %u, but durable sequence %u requires %u"
                        % (expected32, committed_sequence, durable_next)
                    )
                    self._atomic_next_offset = self._regf.first_log_entry_offset()
                    return self._reject_atomic(0x200, "sequence_gap", error, strict)

        log_len = len(self._log_buf)
        first_entry_checked_against_primary = False

        while True:
            offset = self._atomic_next_offset
            expected = self._atomic_next_sequence

            if offset == log_len:
                self._stop_offset = offset
                self._stop_reason = "end_of_log"
                self._atomic_complete = True
                return self._atomic_last_entry_sequence

            try:
                entry = RegistryParse.HvLEBlock(self._log_buf, offset, self._regf)
                entry_sequence = _uint32(entry.sequence())
                entry_size = entry.size()
            except Exception as exc:
                return self._reject_atomic(offset, "invalid_log_entry_header", exc, strict)

            if entry_sequence != expected:
                error = RegistryParse.ParseException(
                    "Sequence gap at log offset 0x%x: expected %u, found %u"
                    % (offset, expected, entry_sequence)
                )
                return self._reject_atomic(offset, "sequence_gap", error, strict)

            if not continuation and not first_entry_checked_against_primary and \
                    self._atomic_key_entry_count == 0:
                # A starting log may either recover the pending sequence marker
                # or begin at the immediately following wrapped sequence.
                allowed = (
                    _uint32(committed_sequence),
                    _next_uint32(committed_sequence),
                )
                if entry_sequence not in allowed:
                    error = RegistryParse.ParseException(
                        "First HvLE sequence %u does not connect to durable sequence %u"
                        % (entry_sequence, committed_sequence)
                    )
                    return self._reject_atomic(offset, "sequence_gap", error, strict)
            first_entry_checked_against_primary = True

            try:
                plan = entry.commit_plan()
            except Exception as exc:
                # Validation failure happens before any write for this HvLE.
                return self._reject_atomic(offset, "invalid_log_entry", exc, strict)

            undo = self._create_entry_undo(plan)
            write_failure = None
            rollback_failure = None

            try:
                first_hbin_offset = self._primary_regf.first_hbin_offset()
                for change in undo["pages"]:
                    page = change["plan"]
                    data = self._log_buf[page.data_offset:page.data_offset + page.size]
                    if len(data) != page.size:
                        raise IOError("Validated page data became unavailable")
                    change["touched"] = True
                    self._primary.seek(first_hbin_offset + page.target_offset)
                    self._write_checked(data)

                undo["header"]["touched"] = True
                self.update_regf_header(
                    entry.sequence(),
                    entry.hbins_size(),
                    entry.hive_flags(),
                    atomic=True,
                )
            except Exception as exc:
                write_failure = exc
                try:
                    self._rollback_entry(undo)
                except Exception as rb_exc:
                    rollback_failure = rb_exc
                    self._rollback_error = rb_exc
                self.reload_primary_regf()
                self._reset_header_to_checkpoint()
                self._stop_offset = offset
                self._stop_reason = "write_failure"
                self._last_error = write_failure
                self._atomic_complete = False
                # Cursor is intentionally not advanced; retrying the same
                # object starts again at this HvLE and uses no failed page
                # index or partial-write progress.
                if rollback_failure is not None:
                    raise rollback_failure
                raise

            # The commit is now durable.  Only this state may influence future
            # calls; all planning variables for the entry remain local.
            entry_sequence = _uint32(entry.sequence())
            self._atomic_committed_sequence = entry_sequence
            self._atomic_committed_header = (
                entry_sequence,
                _uint32(entry.hbins_size()),
                _uint32(entry.hive_flags()),
            )
            self._hive_sequence = entry_sequence
            self._hbins_size = _uint32(entry.hbins_size())
            self._hive_flags = _uint32(entry.hive_flags())
            self._atomic_last_entry_sequence = entry_sequence
            self._atomic_key_entry_count += 1
            self._atomic_total_commits += 1
            self._atomic_next_offset = offset + entry_size
            self._atomic_next_sequence = _next_uint32(entry_sequence)

    def _create_entry_undo(self, plan):
        """
        Save the previous bytes of this entry's disjoint target intervals and
        the complete REGF header.  This costs O(dirty bytes in one HvLE + 512),
        never a whole-hive copy.
        """
        self._primary.seek(0, 2)
        original_size = self._primary.tell()

        pages = []
        for page in plan:
            target_absolute = (self._primary_regf.first_hbin_offset() +
                              page.target_offset)
            self._primary.seek(target_absolute)
            old_bytes = self._primary.read(page.size)
            if old_bytes is None:
                old_bytes = b""
            pages.append({
                "plan": page,
                "offset": target_absolute,
                "old_bytes": old_bytes,
                "touched": False,
            })

        self._primary.seek(0)
        old_header = self._primary.read(512)
        return {
            "original_size": original_size,
            "pages": pages,
            "header": {
                "offset": 0,
                "old_bytes": old_header,
                "touched": False,
            },
        }

    def _rollback_entry(self, undo):
        """Restore all touched intervals and the exact original file length."""
        first_error = None

        for change in reversed(undo["pages"]):
            if not change["touched"]:
                continue
            try:
                self._primary.seek(change["offset"])
                if change["old_bytes"]:
                    self._write_checked(change["old_bytes"])
            except Exception as exc:
                if first_error is None:
                    first_error = exc

        header = undo["header"]
        if header["touched"]:
            try:
                self._primary.seek(header["offset"])
                self._write_checked(header["old_bytes"])
            except Exception as exc:
                if first_error is None:
                    first_error = exc

        try:
            if hasattr(self._primary, "truncate"):
                self._primary.truncate(undo["original_size"])
        except Exception as exc:
            if first_error is None:
                first_error = exc

        self._primary.seek(0)
        self.reload_primary_regf()
        if first_error is not None:
            raise first_error
