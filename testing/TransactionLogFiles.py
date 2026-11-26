#!/usr/bin/env python

from __future__ import print_function
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from io import BytesIO as StringIO
except ImportError:  # Python 2
    from StringIO import StringIO

from Registry import Registry, RegistryLog

atomic = "--atomic" in sys.argv[1:]
cli_args = [arg for arg in sys.argv[1:] if arg != "--atomic"]

def print_test_testAAAA_testBBBB(reg):
    try:
        reg.root().find_key('testAAAA')
        print('testAAAA found!')
    except Exception:
        print('testAAAA not found!')

    try:
        reg.root().find_key('testBBBB')
        print('testBBBB found!')
    except Exception:
        print('testBBBB not found!')

def print_test_fdenytsconnections(reg):
    val = reg.root().find_key('ControlSet001\\Control\\Terminal Server').value('fDenyTSConnections').value()
    print('fDenyTSConnections = ' + str(val))

if len(cli_args) != 3:
    print('You need to specify 3 files to test!')
    print('Usage: TransactionLogFiles.py [--atomic] PRIMARY LOG1 LOG2')
    sys.exit(255)

primary_filepath = cli_args[0]
log1_filepath = cli_args[1]
log2_filepath = cli_args[2]

primary = StringIO()
with open(primary_filepath, 'rb') as f:
    primary.write(f.read())

primary.seek(0)
log1 = RegistryLog.RegistryLog(primary, log1_filepath)
primary.seek(0)
log2 = RegistryLog.RegistryLog(primary, log2_filepath)
primary.seek(0)

reg = Registry.Registry(primary)

# Run the tests for the first time
print_test_testAAAA_testBBBB(reg)
print_test_fdenytsconnections(reg)

r = reg._regf.recovery_required()
if not (r.recover_header or r.recover_data):
    print('Recovery not required!')
    sys.exit(0)

if not r.recover_header:
    print('Current hbins size: ' + str(reg._regf.hbins_size()))

print('Header recovery: ' + str(r.recover_header))
print('Data recovery: ' + str(r.recover_data))

apply_first = False
apply_second = False
logs_count = 0

print('Atomic HvLE commit mode: ' + str(atomic))

recovery_kwargs = {'atomic': True} if atomic else {}

def next_sequence(sequence):
    if atomic:
        from ctypes import c_uint32
        return c_uint32(sequence + 1).value
    return sequence + 1

if log1.is_eligible_log():
    logs_count += 1
    apply_first = True
if log2.is_eligible_log():
    logs_count += 1
    apply_second = True

print('Eligible log files count: ' + str(logs_count))

if logs_count == 1:
    if apply_first:
        print('Applying the first log')
        seqnum = log1.recover_hive(**recovery_kwargs)
        print('Finishing with sequence number = ' + str(seqnum))
    elif apply_second:
        print('Applying the second log')
        seqnum = log2.recover_hive(**recovery_kwargs)
        print('Finishing with sequence number = ' + str(seqnum))
    else:
        print('Bug!')
elif logs_count == 2:
    first_then_second = log1.is_starting_log(log2)
    if (not r.recover_header) and first_then_second:
        print('Applying the first log')
        seqnum = log1.recover_hive(**recovery_kwargs)
        print('Finishing with sequence number = ' + str(seqnum))
        print('Applying the second log')
        seqnum = log2.recover_hive_continue(next_sequence(seqnum), **recovery_kwargs)
        print('Finishing with sequence number = ' + str(seqnum))
    elif (not r.recover_header):
        print('Applying the second log')
        seqnum = log2.recover_hive(**recovery_kwargs)
        print('Finishing with sequence number = ' + str(seqnum))
        print('Applying the first log')
        seqnum = log1.recover_hive_continue(next_sequence(seqnum), **recovery_kwargs)
        print('Finishing with sequence number = ' + str(seqnum))
    else:
        if first_then_second:
            print('Applying the second log')
            seqnum = log2.recover_hive(**recovery_kwargs)
            print('Finishing with sequence number = ' + str(seqnum))
        else:
            print('Applying the first log')
            seqnum = log1.recover_hive(**recovery_kwargs)
            print('Finishing with sequence number = ' + str(seqnum))

primary.seek(0)
reg = Registry.Registry(primary)

# Run the tests again
print_test_testAAAA_testBBBB(reg)
print_test_fdenytsconnections(reg)

# Print the final values of the updated REGF block
print('hive_sequence1 = ' + str(reg._regf.hive_sequence1()))
print('hive_sequence2 = ' + str(reg._regf.hive_sequence2()))

r = reg._regf.recovery_required()
if not (r.recover_header or r.recover_data):
    print('Recovery not required!')
    print('Current hbins size: ' + str(reg._regf.hbins_size()))

else:
    print('Recovery is required! Bug!')
    print('REGF block checksum written: ' + str(reg._regf.checksum()))
    print('REGF block checksum calculated: ' + str(reg._regf.calculate_checksum()))
