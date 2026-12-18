"""Logic tests for scripts/replay_evtx.py with synthetic events.

The public attack data in docs/replay_results.md has no brute force, RDP fan-out,
account-plus-admin or mass-encryption activity, so the correlation rules are
checked here with hand-built events: one case that must fire, one that must not.
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import replay_evtx as r

RULES = {det: docs for det, _, docs in r.load_rules()}
T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


REGISTRY = {d["name"]: d for docs in RULES.values() for d in docs if "name" in d}


def fire(det, events):
    out = []
    for top in (d for d in RULES[det] if "name" not in d):
        out += r.evaluate(top, events, REGISTRY)
    return out


def sec(eid, minute, **f):
    return {"EventID": eid, "Channel": "Security", "Provider": "Microsoft-Windows-Security-Auditing",
            "Computer": f.pop("Computer", "WS01"), "_time": T0 + timedelta(minutes=minute), **f}


def sysmon(eid, second, **f):
    return {"EventID": eid, "Channel": "Microsoft-Windows-Sysmon/Operational", "Provider": "Microsoft-Windows-Sysmon",
            "Computer": "WS01", "_time": T0 + timedelta(seconds=second), **f}


def test_det001_ten_failures_fire_nine_do_not():
    ten = [sec(4625, i * 0.5, IpAddress="10.0.0.9", TargetUserName="alice") for i in range(10)]
    assert fire("DET-001", ten)
    assert not fire("DET-001", ten[:9])


def test_det002_success_after_burst():
    burst = [sec(4625, i * 0.5, IpAddress="10.0.0.9", TargetUserName="alice") for i in range(10)]
    ok = sec(4624, 6, IpAddress="10.0.0.9", TargetUserName="alice", LogonType=3)
    assert fire("DET-002", burst + [ok])
    late = sec(4624, 40, IpAddress="10.0.0.9", TargetUserName="alice", LogonType=3)
    assert not fire("DET-002", burst + [late])


def test_det003_rdp_to_four_hosts():
    ev = [sec(4624, i * 5, LogonType=10, IpAddress="10.1.1.5", Computer=f"SRV{i}") for i in range(4)]
    assert fire("DET-003", ev)
    assert not fire("DET-003", ev[:3])
    public = [dict(e, IpAddress="8.8.8.8") for e in ev]
    assert not fire("DET-003", public)


def test_det005_filter_excludes_defender():
    bad = sysmon(10, 0, TargetImage=r"C:\Windows\system32\lsass.exe", GrantedAccess="0x1010",
                 SourceImage=r"C:\Users\x\mimikatz.exe")
    av = dict(bad, SourceImage=r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe")
    assert fire("DET-005", [bad])
    assert not fire("DET-005", [av])


def test_det006_new_account_then_admin_same_sid():
    created = sec(4720, 0, TargetSid="S-1-5-21-1-1001", TargetUserName="backdoor")
    added = sec(4732, 3, MemberSid="S-1-5-21-1-1001", TargetUserName="Administrators")
    assert fire("DET-006", [created, added])
    other = dict(added, MemberSid="S-1-5-21-1-1002")
    assert not fire("DET-006", [created, other])


def test_det008_three_hundred_files_in_a_minute():
    writes = [sysmon(11, i * 0.15, Image=r"C:\Users\x\locker.exe", TargetFilename=rf"C:\Share\d{i % 25}\f{i}.docx.locked")
              for i in range(300)]
    assert fire("DET-008", writes)
    assert not fire("DET-008", writes[:299])


def test_windash_catches_slash_form():
    ev = sysmon(1, 0, Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                CommandLine="powershell.exe /enc SQBFAFgA")
    assert fire("DET-004", [ev])
