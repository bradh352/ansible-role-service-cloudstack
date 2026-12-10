#!/usr/bin/env python3
"""
Tests for files/cloudstack-rbd-migrate.py.

There is no test framework or CI in this repo, so this is a self-contained
script: run `python3 tests/test_cloudstack_rbd_migrate.py`, exit status 0 means
everything passed.  pymysql, rados and rbd are stubbed out, so no dependencies
are needed beyond the standard library.

Coverage is weighted towards what can lose data or hit the wrong rows:

- the one volumes UPDATE: it binds every identity column, and commits only when
  exactly one row matched;
- unit selection: project and Kubernetes VMs are protected, --vm must name
  exactly one unit, and --delete-snapshots never applies to protected VMs;
- --live: the image is linked and the row repointed before the VM starts, a
  failure before the VM starts aborts and restores the source, and a failure
  after it starts never aborts (the VM has written to the destination).
"""

import argparse
import importlib.util
import os
import sys
import types

# --- stub the third party imports before loading the script under test --------

pymysql = types.ModuleType("pymysql")
pymysql.cursors = types.SimpleNamespace(DictCursor=None)
sys.modules["pymysql"] = pymysql
sys.modules["rados"] = types.ModuleType("rados")
sys.modules["rbd"] = types.ModuleType("rbd")

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "files", "cloudstack-rbd-migrate.py")
spec = importlib.util.spec_from_file_location("cloudstack_rbd_migrate", SCRIPT)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.log = lambda *a: None
m.write_status = lambda **k: None

# ============================================================ UPDATE + selection
class Cur:
    def __init__(s, conn): s.c = conn
    def __enter__(s): return s
    def __exit__(s, *a): pass
    def execute(s, q, p=()):
        s.c.log.append((q, p)); return s.c.rowcount
    def fetchone(s): return {"n": s.c.rowcount}
class Conn:
    def __init__(s, rowcount): s.rowcount, s.log, s.ops = rowcount, [], []
    def cursor(s): return Cur(s)
    def begin(s): s.ops.append("begin")
    def commit(s): s.ops.append("commit")
    def rollback(s): s.ops.append("rollback")

ident = {"id": 7, "uuid": "u7", "path": "img7", "pool_id": 1, "instance_id": 70, "state": "Ready", "removed": None}
for rc, want in ((1, ["begin", "commit"]), (0, ["begin", "rollback"]), (2, ["begin", "rollback"])):
    c = Conn(rc); n = m.db_set_volume_pool(c, ident, 11)
    assert c.ops == want, (rc, c.ops); assert n == rc
    q, p = c.log[0]
    assert q.strip().startswith("update volumes set pool_id = %s, last_pool_id = %s where id = %s and uuid = %s and path = %s and pool_id = %s and instance_id <=> %s and state = %s and removed is null"), q
    assert p == (11, 1, 7, "u7", "img7", 1, 70, "Ready"), p
    assert q.count("%s") == len(p)
print("update: commit only on exactly 1 row; rollback on 0 and 2; params bound:", p)

c = Conn(1); c.ops = []
class Boom(Conn):
    def cursor(s): raise RuntimeError("db down")
b = Boom(1)
try: m.db_set_volume_pool(b, ident, 11)
except RuntimeError: pass
assert b.ops == ["begin", "rollback"]; print("update: rollback on exception")

def vol(i, vm, name, acct=1, vmacct=1, pool=1, rows=1, vmname=None):
    return {"class": "VOLUME", "pool": "vm-images", "name": f"img{i}", "children": 0, "snaps": [], "used": i,
            "size": 10, "parent": None, "live_volume_rows": rows,
            "cs_pool": {"id": pool, "name": "vm-images"},
            "volume": {"id": i, "uuid": f"u{i}", "state": "Ready", "vm_id": vm, "vm_uuid": f"vm{vm}" if vm else None,
                       "vm_removed": None, "vm_type": "User", "vm_state": "Running", "vm_name": vmname or f"n{vm}",
                       "account_name": "a", "account_type": acct, "project_name": "p" if acct == 5 else None,
                       "vm_account_type": vmacct, "volume_type": "ROOT"}}
inv = [vol(1, 10, "x", vmname="dev"), vol(2, 20, "y", vmname="dev"),          # two dev VMs named 'dev'
       vol(3, 30, "z"), vol(4, 30, "z2", acct=5),                              # dev VM with a project data disk
       vol(5, 50, "w", vmacct=5),                                              # project-owned VM, user volume
       vol(6, 60, "d", rows=2),                                                # duplicate live rows
       vol(8, 80, "k", vmname="k8s-node-1"), vol(9, 90, "e", pool=11)]         # k8s; already on dest
dest = {"id": 11}
A = lambda **kw: argparse.Namespace(**{"source_pool": None, "vm": None, "order": "used", "skip_stopped": False, "delete_snapshots": False, **kw})
dev, prot, skipped = m.build_relocate_units(inv, A(), dest, {}, set(), set())
print("developer:", [u["id"] for u in dev]); print("protected:", [(u["id"], u["protected"]) for u in prot])
print("skipped:", [(s[0]["name"], s[1]) for s in skipped])
assert {u["id"] for u in dev} == {"vm10", "vm20"}
assert {u["id"] for u in prot} == {"vm30", "vm50", "vm80"}
assert [s[0]["name"] for s in skipped] == ["img6"]
for sel in (["dev"], ["vm30", "vm10"]):
    try: m.build_relocate_units(inv, A(vm=sel), dest, {}, set(), set()); raise AssertionError(sel)
    except SystemExit as e: print(f"--vm {sel}: refused ->", str(e)[:110])
ch, _, _ = m.build_relocate_units(inv, A(vm=["vm30"]), dest, {}, set(), set()); assert [u["id"] for u in ch] == ["vm30"]
ch, _, _ = m.build_relocate_units(inv, A(vm=["vm10", "u2"]), dest, {}, set(), set()); assert {u["id"] for u in ch} == {"vm10", "vm20"}
print("--vm by uuid: ok (one protected alone; several developer)")

sv = lambda i, vm, **kw: dict(vol(i, vm, "s", **kw), snaps=["s1"])
inv2 = [sv(11, 110), vol(12, 110, "ok"),           # dev VM: one snapshotted disk + one clean disk
        sv(13, 130, acct=5),                         # protected VM with a snapshotted disk
        vol(14, 140, "vmsnap"),                      # dev VM blocked only by a VM snapshot
        vol(15, 150, "vmsnapP", vmacct=5)]           # protected VM blocked only by a VM snapshot
vmsnap = {140, 150}
dev, prot, sk = m.build_relocate_units(inv2, A(), dest, {}, set(), vmsnap)
assert {u["id"] for u in dev} == {"vm110"} and [i["name"] for i in dev[0]["images"]] == ["img12"], dev
assert {u["id"] for u in prot} == set(), prot
assert sorted(x[0]["name"] for x in sk) == ["img11", "img13", "img14", "img15"]
assert all("--delete-snapshots" in x[1] for x in sk)
print("no flag: snapshot volumes skipped, clean disk of same VM still planned:", [(x[0]["name"], x[1][:40]) for x in sk])
dev, prot, sk = m.build_relocate_units(inv2, A(delete_snapshots=True), dest, {}, set(), vmsnap)
d = {u["id"]: u for u in dev}
assert set(d) == {"vm110", "vm140"}, d.keys()
assert {i["name"]: i["delete_snapshots"] for i in d["vm110"]["images"]} == {"img11": True, "img12": False}
assert d["vm140"]["images"][0]["delete_snapshots"] is True
assert prot == [], [u["id"] for u in prot]                         # protected units had only snapshotted disks
assert sorted(x[0]["name"] for x in sk) == ["img13", "img15"] and all("never applies to protected" in x[1] for x in sk)
print("flag: dev snapshots lifted; protected never:", [(x[0]["name"], x[1][:60]) for x in sk])
try:
    m.build_relocate_units(inv2, A(delete_snapshots=True, vm=["vm130"]), dest, {}, set(), vmsnap); raise AssertionError
except SystemExit as e: print("--vm on protected snapshotted VM: refused ->", str(e)[:70])
class FakeConn: pass
u = {"protected": "project p", "images": [dict(sv(1, 1), delete_snapshots=True)]}
calls = []
m.cmk = lambda *a: calls.append(a)
m.delete_unit_snapshots(FakeConn(), u, lambda *a, **k: None); assert calls == []
print("delete_unit_snapshots on a protected unit: no API calls")

# ============================================================ --live

class World:
    """Fake rbd + DB: tracks which images exist and the migration link."""
    def __init__(s, flatten=True, fail=None):
        s.imgs = {"vm-images-ec-meta/img": {"size": 10, "data_pool": "vm-images-ec", "parent": ("p", "t", "s") if flatten else None, "snaps": []}}
        s.mig = None; s.ops = []; s.fail = fail or set(); s.db_rows = 1
    def run(s, cmd, check=True, timeout=None):
        s.ops.append(" ".join(cmd[:3]))
        class P: returncode = 0; stdout = ""; stderr = ""
        if cmd[:3] == ["rbd", "migration", "prepare"]:
            if "prepare" in s.fail: raise RuntimeError("prepare boom")
            src, dst = cmd[-2], cmd[-1]
            s.imgs[dst] = dict(s.imgs[src], data_pool="vm-images-ec62", parent=None if "--flatten" in cmd else s.imgs[src]["parent"])
            s.mig = {"source_image_name": "img", "dest_image_name": "img"} if "badlink" not in s.fail else {"source_image_name": "other", "dest_image_name": "img"}
        elif cmd[:3] == ["rbd", "migration", "abort"]:
            s.imgs.pop("vm-images-ec62-meta/img", None); s.mig = None
        elif cmd[:3] == ["rbd", "migration", "commit"]:
            if "commit" in s.fail: raise RuntimeError("commit boom")
            s.imgs.pop("vm-images-ec-meta/img", None); s.mig = None
        elif cmd[:2] == ["rbd", "sparsify"]: pass
        return P()
    def execute(s, spec):
        s.ops.append("execute")
        if "execute" in s.fail: raise RuntimeError("execute boom")

def setup(w):
    m.run = w.run; m.migration_execute = w.execute
    m.rbd_status = lambda spec: {"migration": w.mig} if w.mig else {}
    m.rbd_exists = lambda spec: spec in w.imgs
    m.image_fingerprint = lambda spec: dict(w.imgs[spec])
    m.db_volume_identity = lambda conn, vid: dict(IDENT)
    def dbset(conn, ident, dest):
        w.ops.append("db_update")
        if "db" in w.fail: return 0
        return 1
    m.db_set_volume_pool = dbset

IDENT = {"id": 7, "uuid": "u7", "path": "img", "pool_id": 4, "instance_id": 70, "state": "Ready", "removed": None}
m.expected_identity = lambda im: dict(IDENT)
im = {"pool": "vm-images-ec-meta", "name": "img", "volume": {"id": 7, "uuid": "u7"}, "cs_pool": {"id": 4}}
dest = {"id": 11, "name": "vm-images-ec62", "path": "vm-images-ec62-meta", "data_pool": "vm-images-ec62"}
J = []; jr = lambda ev, **k: J.append(ev)

# 1. happy path, flattened clone: prepare+db before VM start; execute/commit/sparsify in finisher
w = World(); setup(w); J.clear()
fin = m.relocate_live_prepare(None, im, dest, jr)
assert w.ops == ["rbd migration prepare", "db_update"], w.ops
assert "execute" not in w.ops
fin()
assert w.ops[2:] == ["execute", "rbd migration commit", "rbd sparsify --no-progress"], w.ops
assert "vm-images-ec-meta/img" not in w.imgs and J[-1] == "committed", J
print("happy path:", w.ops)

# 2. prepare fails -> nothing else, source intact
w = World(fail={"prepare"}); setup(w); J.clear()
try: m.relocate_live_prepare(None, im, dest, jr); raise AssertionError
except RuntimeError as e: assert "prepare boom" in str(e)
assert "db_update" not in w.ops and "vm-images-ec-meta/img" in w.imgs; print("prepare fail: no DB write, source intact")

# 3. wrong link -> abort, no DB write
w = World(fail={"badlink"}); setup(w); J.clear()
try: m.relocate_live_prepare(None, im, dest, jr); raise AssertionError
except RuntimeError: pass
assert "db_update" not in w.ops and "rbd migration abort" in w.ops and "aborted" in J and "vm-images-ec62-meta/img" not in w.imgs
print("bad link: aborted before DB write")

# 4. DB update matches 0 rows -> abort, source restored, error
w = World(fail={"db"}); setup(w); J.clear()
try: m.relocate_live_prepare(None, im, dest, jr); raise AssertionError
except m.UnsafeState: raise
except RuntimeError as e: assert "DB update failed" in str(e)
assert w.ops[-1] == "rbd migration abort" and "aborted" in J and "vm-images-ec62-meta/img" not in w.imgs
print("db fail: aborted, source restored:", w.ops)

# 5. execute fails after VM is up -> LiveIncomplete, NO abort, source kept
w = World(fail={"execute"}); setup(w); J.clear()
fin = m.relocate_live_prepare(None, im, dest, jr)
try: fin(); raise AssertionError
except m.LiveIncomplete as e: assert "DO NOT abort" in str(e)
assert "rbd migration abort" not in w.ops and "vm-images-ec-meta/img" in w.imgs and J[-1] == "live_incomplete"
print("execute fail: LiveIncomplete, no abort")

# 6. commit fails -> same
w = World(fail={"commit"}); setup(w); J.clear()
fin = m.relocate_live_prepare(None, im, dest, jr)
try: fin(); raise AssertionError
except m.LiveIncomplete: pass
assert "rbd migration abort" not in w.ops; print("commit fail: LiveIncomplete, no abort")

# 7. no parent -> no flatten, no sparsify
w = World(flatten=False); setup(w)
m.relocate_live_prepare(None, im, dest, jr)()
assert "rbd sparsify --no-progress" not in w.ops and not any("--flatten" in o for o in w.ops); print("no parent: no flatten/sparsify")

# --- process_unit ordering
args = argparse.Namespace(stop_timeout=1, start_timeout=1, unwatch_timeout=1)
def pu(fail_start=False, fins_fail=False):
    ev = []
    state = {"s": "Running"}
    m.vm_state = lambda u: {"state": state["s"], "hostname": "h"}
    def cmk(*a):
        ev.append(a[0])
        if a[0] == "start" and fail_start: raise RuntimeError("start boom")
        state["s"] = "Stopped" if a[0] == "stop" else "Running"
    m.cmk = cmk; m.wait_vm_state = lambda u, want, t: {"state": want, "hostname": "h"}; m.wait_unwatched = lambda *a: None
    def move(im, j):
        ev.append("prepare:" + im["name"])
        def f():
            ev.append("finish:" + im["name"])
            if fins_fail: raise m.LiveIncomplete("x")
        return f
    u = {"kind": "vm", "id": "v", "vm_name": "t", "images": [{"pool": "p", "name": "a"}, {"pool": "p", "name": "b"}]}
    err = None
    try: m.process_unit(u, args, lambda *a, **k: None, move)
    except Exception as e: err = e
    return ev, err
ev, err = pu(); assert ev == ["stop", "prepare:a", "prepare:b", "start", "finish:a", "finish:b"] and err is None, ev
print("process_unit live order:", ev)
ev, err = pu(fail_start=True); assert ev[-2:] == ["finish:a", "finish:b"] and "start boom" in str(err), (ev, err)
print("start fails: copies still finished, error reported:", str(err)[:40])
ev, err = pu(fins_fail=True); assert ev[-2:] == ["finish:a", "finish:b"] and err is not None
print("finisher fails: the other image still finished")
print("ALL PASS")
