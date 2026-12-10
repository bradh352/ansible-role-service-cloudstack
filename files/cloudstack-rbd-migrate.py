#!/usr/bin/env python3
"""Audit CloudStack RBD primary storage and move misplaced volumes onto the EC data pool.

Run as root on a management node that is also a Ceph admin node (the admin
keyring in /etc/ceph) and has a working root `cmk` profile.

  inventory   classify every image in every CloudStack RBD primary pool
              (live volume / template / leaked / orphan), flag images whose
              data is not in the pool's configured rbd_default_data_pool, and
              report consumed size and the raw capacity a move would reclaim.
  migrate     walk the misplaced volumes one VM at a time: gracefully stop the
              VM, run an in-place `rbd migration` onto the data pool, verify
              it, and start the VM again.
  relocate    move volumes to a different CloudStack primary pool
              (--dest-pool): stop the VM, `rbd migration` the image into the
              destination pool (flattening template clones), verify it, point
              volumes.pool_id at the new pool, and start the VM again.
              Project-owned (core infrastructure) and Kubernetes VMs are only
              listed; they move one per run, named with --vm.
              With --live the VM is down only for a stop/start: it is started
              on the linked destination image and the copy runs underneath it.

Every run writes a JSON-lines journal and a live status.txt to --log-dir.
Always look at --dry-run first; it lists each volume, any snapshot that
--delete-snapshots would delete, and proves the volume UPDATE matches exactly
one row for every planned volume.

  cloudstack-rbd-migrate inventory
  cloudstack-rbd-migrate relocate --dest-pool vm-images-ec62 --source-pool vm-images --dry-run
  cloudstack-rbd-migrate relocate --dest-pool vm-images-ec62 --vm <name|uuid> --live

The DB password is taken from $CS_DB_PASSWORD or prompted for; it is never
written anywhere.
"""

import argparse
import re
import datetime
import getpass
import json
import os
import signal
import subprocess
import sys
import time
import warnings

import pymysql
import rados
import rbd

warnings.filterwarnings("ignore", category=DeprecationWarning, module=__name__)

CEPH_CONF = "/etc/ceph/ceph.conf"
DB_PROPS = "/etc/cloudstack/management/db.properties"
LOG_DIR = "/var/log/cloudstack-rbd-migrate"  # --log-dir

# Raw bytes per stored byte, used for the savings estimate.
REPLICATED_FACTOR = {}  # filled from `ceph osd pool ls detail`
EC_FACTOR = {}

# ceph-csi (the Kubernetes RBD driver) names its images csi-vol-*/csi-snap-*,
# tags them with csi.* image metadata and keeps omap bookkeeping objects in
# the pool. Anything that looks like that is never reported as leaked.
CSI_NAME_PREFIXES = ("csi-vol-", "csi-snap-")
CSI_OMAP_OBJECTS = ("csi.volumes.default", "csi.snaps.default")

GiB = 1024 ** 3
TiB = 1024 ** 4

_stop_requested = False

# Live progress for `migrate`, rewritten to LOG_DIR/status.txt on every change.
STATUS = {}
RE_PCT = re.compile(r"(\d+)% complete")


def log(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", flush=True)


def fmt_bytes(n):
    if n is None:
        return "-"
    if n >= TiB:
        return f"{n / TiB:.2f}T"
    return f"{n / GiB:.1f}G"


class UnsafeState(RuntimeError):
    """An image was left mid-migration or changed; its VM must not be started."""


def run(cmd, check=True, timeout=None):
    """Run a command, return stdout. Raises on a non-zero exit when check is set."""
    # Own session: a Ctrl-C at the terminal must not kill an in-flight rbd/cmk.
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, start_new_session=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed rc={p.returncode}: {p.stderr.strip() or p.stdout.strip()}")
    return p


# --------------------------------------------------------------------------- DB


def db_connect(args):
    props = {}
    try:
        with open(DB_PROPS) as f:
            for line in f:
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.strip().split("=", 1)
                    props[k] = v
    except OSError:
        pass
    host = args.db_host or props.get("db.cloud.host", "localhost")
    port = int(args.db_port or props.get("db.cloud.port", 3306))
    user = args.db_user or props.get("db.cloud.username", "cloud")
    name = props.get("db.cloud.name", "cloud")
    password = os.environ.get("CS_DB_PASSWORD") or getpass.getpass(f"DB password for {user}@{host}: ")
    return pymysql.connect(host=host, port=port, user=user, password=password, database=name,
                           cursorclass=pymysql.cursors.DictCursor, autocommit=True)


def db_rbd_pools(conn):
    """CloudStack RBD primary storage pools and their configured data pool."""
    with conn.cursor() as c:
        c.execute("""
            select sp.id, sp.uuid, sp.name, sp.path,
                   (select d.value from storage_pool_details d
                     where d.pool_id = sp.id and d.name = 'rbd_default_data_pool') data_pool
              from storage_pool sp
             where sp.pool_type = 'RBD' and sp.removed is null""")
        return c.fetchall()


# Kubernetes cluster nodes are not migrated unless --include-protected is given.
# Membership comes from the CKS tables; the name prefix catches nodes missing
# from them (seen on staging).
K8S_NAME_PREFIX = "k8s-"
# Project accounts (shared infra, CI, IT, testbeds) are not migrated unless
# --include-protected is given.
EXCLUDED_ACCOUNT_PREFIXES = ("PrjAcct",)


def db_k8s_vms(conn):
    """vm_id -> Kubernetes cluster name for every CKS cluster member."""
    with conn.cursor() as c:
        c.execute("""select m.vm_id, c.name from kubernetes_cluster_vm_map m
                       join kubernetes_cluster c on c.id = m.cluster_id""")
        return {r["vm_id"]: r["name"] for r in c.fetchall()}


# account.type for the hidden account that owns a project's resources.
ACCOUNT_TYPE_PROJECT = 5


def db_primary_snapshot_volumes(conn):
    """Volume ids that have CloudStack snapshots kept on primary storage.

    Those snapshot rows reference the volume's pool (snapshot_store_ref.store_id),
    so moving the image to another pool would orphan them.
    """
    with conn.cursor() as c:
        c.execute("""select distinct sn.volume_id from snapshot_store_ref s
                       join snapshots sn on sn.id = s.snapshot_id
                      where s.store_role = 'Primary' and s.state <> 'Destroyed'
                        and sn.removed is null""")
        return {r["volume_id"] for r in c.fetchall()}


def db_volume_snapshots(conn, vol_id):
    """Live CloudStack snapshots of one volume (any type, including VM-snapshot members)."""
    with conn.cursor() as c:
        c.execute("""select id, uuid, name, snapshot_type, status, created from snapshots
                      where volume_id = %s and removed is null and status <> 'Destroyed'
                      order by created""", (vol_id,))
        return c.fetchall()


def db_vm_snapshots(conn, vm_id):
    """Live VM snapshots of one VM."""
    with conn.cursor() as c:
        c.execute("""select id, uuid, name, state, created from vm_snapshots
                      where vm_id = %s and removed is null order by created""", (vm_id,))
        return c.fetchall()


def db_vm_snapshot_vms(conn):
    """vm ids with live VM snapshots (also tied to the volumes' current pool)."""
    with conn.cursor() as c:
        c.execute("select distinct vm_id from vm_snapshots where removed is null")
        return {r["vm_id"] for r in c.fetchall()}


# Fields of a volume row that must not change between inventory and relocation.
VOLUME_IDENTITY = ("id", "uuid", "path", "pool_id", "instance_id", "state", "removed")


def db_volume_identity(conn, vol_id):
    """Fresh copy of the identity fields of one volume row (None if the row is gone)."""
    with conn.cursor() as c:
        c.execute(f"select {', '.join(VOLUME_IDENTITY)} from volumes where id = %s", (vol_id,))
        rows = c.fetchall()
    return rows[0] if len(rows) == 1 else None


def expected_identity(im):
    v = im["volume"]
    return {"id": v["id"], "uuid": v["uuid"], "path": im["name"], "pool_id": im["cs_pool"]["id"],
            "instance_id": v["vm_id"], "state": "Ready", "removed": None}


# The one WHERE clause the relocation UPDATE uses; the dry run counts its matches too.
IDENTITY_WHERE = ("id = %s and uuid = %s and path = %s and pool_id = %s "
                  "and instance_id <=> %s and state = %s and removed is null")


def identity_params(ident):
    return (ident["id"], ident["uuid"], ident["path"], ident["pool_id"], ident["instance_id"], ident["state"])


def db_count_identity(conn, ident):
    """How many rows the relocation UPDATE would touch for this volume, without touching any."""
    with conn.cursor() as c:
        c.execute(f"select count(*) n from volumes where {IDENTITY_WHERE}", identity_params(ident))
        return c.fetchone()["n"]


def db_set_volume_pool(conn, ident, dest_pool_id):
    """Point exactly one volume row at its new pool, inside an explicit transaction.

    Every identity field is in the WHERE clause, so the statement can only match the
    one row that was verified, and only while it still looks exactly like that.
    Anything other than one affected row is rolled back. Returns the row count.
    """
    conn.begin()
    try:
        with conn.cursor() as c:
            n = c.execute(f"update volumes set pool_id = %s, last_pool_id = %s where {IDENTITY_WHERE}",
                          (dest_pool_id, ident["pool_id"]) + identity_params(ident))
        if n != 1:
            conn.rollback()
            return n
        conn.commit()
        return n
    except Exception:
        conn.rollback()
        raise


def db_refs(conn, names):
    """Everything in the DB that references any of the given image names."""
    refs = {n: [] for n in names}
    if not names:
        return refs
    names = list(names)
    with conn.cursor() as c:
        for i in range(0, len(names), 500):
            chunk = names[i:i + 500]
            ph = ",".join(["%s"] * len(chunk))
            c.execute(f"""
                select v.id, v.uuid, v.path, v.name, v.volume_type, v.state, v.pool_id,
                       v.removed, v.size,
                       i.id vm_id, i.uuid vm_uuid, i.name vm_name, i.type vm_type,
                       i.state vm_state, i.removed vm_removed, i.host_id,
                       a.account_name, a.type account_type, p.name project_name,
                       va.type vm_account_type
                  from volumes v
                  left join vm_instance i on i.id = v.instance_id
                  left join account a on a.id = v.account_id
                  left join account va on va.id = i.account_id
                  left join projects p on p.project_account_id = a.id and p.removed is null
                 where v.path in ({ph}) or v.uuid in ({ph})""", chunk + chunk)
            for r in c.fetchall():
                for key in (r["path"], r["uuid"]):
                    if key in refs:
                        refs[key].append(("volume", r))
                        break
            c.execute(f"""
                select r.install_path, r.pool_id, r.state, t.id tmpl_id, t.uuid tmpl_uuid,
                       t.name tmpl_name, t.removed
                  from template_spool_ref r
                  join vm_template t on t.id = r.template_id
                 where r.install_path in ({ph})""", chunk)
            for r in c.fetchall():
                refs[r["install_path"]].append(("template", r))
    return refs


# ------------------------------------------------------------------------- Ceph


def ceph_pool_factors():
    detail = json.loads(run(["ceph", "osd", "pool", "ls", "detail", "--format", "json"]).stdout)
    profiles = {}
    for p in detail:
        if p.get("erasure_code_profile"):
            name = p["erasure_code_profile"]
            if name not in profiles:
                prof = json.loads(run(["ceph", "osd", "erasure-code-profile", "get", name,
                                       "--format", "json"]).stdout)
                profiles[name] = (int(prof["k"]) + int(prof["m"])) / int(prof["k"])
            EC_FACTOR[p["pool_name"]] = profiles[name]
        else:
            REPLICATED_FACTOR[p["pool_name"]] = p["size"]


def raw_factor(pool):
    return EC_FACTOR.get(pool) or REPLICATED_FACTOR.get(pool) or 1


def pool_du(pool, names=()):
    """Consumed bytes per image (head + snapshots) using fast-diff.

    A pool-wide `rbd du` aborts if any image is deleted while it runs (normal
    CloudStack churn), so fall back to one call per image and skip the gone ones.
    """
    def collect(out, used):
        for e in out.get("images", []):
            used[e["name"]] = used.get(e["name"], 0) + e["used_size"]

    used = {}
    p = run(["rbd", "du", "--format", "json", "-p", pool], check=False)
    if p.returncode == 0:
        collect(json.loads(p.stdout), used)
        return used
    log(f"pool-wide du on {pool} failed ({p.stderr.strip().splitlines()[-1:]}), retrying per image")
    for name in names:
        p = run(["rbd", "du", "--format", "json", f"{pool}/{name}"], check=False)
        if p.returncode == 0:
            collect(json.loads(p.stdout), used)
    return used


def scan_pool(cluster, pool, data_pool):
    ioctx = cluster.open_ioctx(pool)
    pool_ids = {cluster.pool_lookup(n): n for n in cluster.list_pools()}
    csi_pool = False
    for obj in CSI_OMAP_OBJECTS:
        try:
            ioctx.stat(obj)
            csi_pool = True
        except rados.ObjectNotFound:
            pass
    if csi_pool:
        log(f"WARNING: {pool} holds ceph-csi bookkeeping objects; every image is treated as possibly CSI-owned")
    images = {}
    try:
        for ent in rbd.RBD().list2(ioctx):
            name = ent["name"]
            try:
                with rbd.Image(ioctx, name, read_only=True) as img:
                    dp_id = img.data_pool_id()
                    try:
                        ps = img.get_parent_image_spec()
                        parent = f"{ps['pool_name']}/{ps['image_name']}@{ps['snap_name']}"
                    except rbd.ImageNotFound:
                        parent = None
                    images[name] = {
                        "pool": pool,
                        "name": name,
                        "size": img.size(),
                        "data_pool": pool_ids.get(dp_id, str(dp_id)),
                        "parent": parent,
                        "snaps": [s["name"] for s in img.list_snaps()],
                        "children": len(list(img.list_children2())),
                        "watchers": len(list(img.watchers_list())),
                        "metadata": dict(img.metadata_list()),
                        "csi": csi_pool or name.startswith(CSI_NAME_PREFIXES),
                        "create_ts": str(img.create_timestamp()),
                        "access_ts": str(img.access_timestamp()),
                        "modify_ts": str(img.modify_timestamp()),
                    }
            except rbd.ImageNotFound:
                continue
            except rbd.Error as e:
                images[name] = {"pool": pool, "name": name, "error": str(e)}
    finally:
        ioctx.close()
    used = pool_du(pool, images.keys())
    for name, im in images.items():
        im["used"] = used.get(name, 0)
        # With no separate data pool librbd reports the image's own pool.
        im["misplaced"] = bool(data_pool) and im.get("data_pool") not in (None, data_pool)
    return images


def rbd_status(spec):
    p = run(["rbd", "status", "--format", "json", spec], check=False)
    return json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else {}


def rbd_info(spec):
    return json.loads(run(["rbd", "info", "--format", "json", spec]).stdout)


# -------------------------------------------------------------------- Inventory


def classify(im, refs, cs_pool_id):
    vols = [r for kind, r in refs if kind == "volume"]
    tmpls = [r for kind, r in refs if kind == "template" and r["pool_id"] == cs_pool_id]
    live = [v for v in vols if v["removed"] is None]
    # relocate refuses images referenced by more than one live volume row.
    im["live_volume_rows"] = len(live)
    if live:
        v = live[0]
        im["volume"] = v
        if v["pool_id"] != cs_pool_id:
            return "VOLUME_POOL_MISMATCH"
        return "VOLUME" if v["path"] == im["name"] else "VOLUME_PENDING"
    if tmpls:
        im["template"] = tmpls[0]
        return "TEMPLATE" if tmpls[0]["removed"] is None else "TEMPLATE_REMOVED"
    if im.get("csi") or any(k.startswith("csi.") for k in im.get("metadata", {})):
        return "CSI"
    if im.get("watchers"):
        return "IN_USE_UNKNOWN"
    if im.get("children"):
        return "PARENT_UNKNOWN"
    if vols:
        im["volume"] = vols[0]
        return "LEAKED_REMOVED_VOLUME"
    return "ORPHAN"


def build_inventory(conn, cluster):
    ceph_pool_factors()
    inv = []
    for sp in db_rbd_pools(conn):
        log(f"scanning {sp['path']} (CloudStack pool '{sp['name']}', data pool {sp['data_pool'] or 'none'})")
        images = scan_pool(cluster, sp["path"], sp["data_pool"])
        refs = db_refs(conn, images.keys())
        for name, im in images.items():
            im["cs_pool"] = sp
            im["class"] = classify(im, refs[name], sp["id"])
            inv.append(im)
    return inv


LEAKED = ("ORPHAN", "LEAKED_REMOVED_VOLUME")
# The RBD clone lands 0-17s after CloudStack logs VOLUME.CREATE (measured on
# leaked volumes whose rows still exist).
CREATE_LAG_MAX = 30
CREATE_LAG_MIN = 2


def trace_usage(conn, inv):
    """Attach CloudStack history to leaked images from usage_event.

    Expunged volume rows are purged after expunged.resources.purge.keep.past.days,
    but usage_event keeps VOLUME.CREATE / VOLUME.DELETE (by numeric volume id, no
    uuid). For an ORPHAN the volume id is recovered by matching the VOLUME.CREATE
    that precedes the RBD clone by a few seconds with the same size and template;
    for LEAKED_REMOVED_VOLUME the id is still known. Under heavy churn (CI
    runners) several same-sized creates fall in the window; those are reported
    as ambiguous with the candidate count and no volume/VM attribution.
    """
    tmpl_ids = {}
    with conn.cursor() as c:
        c.execute("select r.install_path, r.pool_id, r.template_id from template_spool_ref r")
        for r in c.fetchall():
            tmpl_ids[r["install_path"]] = r["template_id"]
        for im in inv:
            if im["class"] not in LEAKED:
                continue
            tr = {}
            if im["class"] == "LEAKED_REMOVED_VOLUME":
                tr = {"vol_id": im["volume"]["id"], "vm_id": im["volume"]["vm_id"], "match": "volume-row"}
            elif im.get("create_ts"):
                created = datetime.datetime.fromisoformat(im["create_ts"])
                parent_img = (im.get("parent") or "").split("/")[-1].split("@")[0]
                c.execute("""
                    select ue.resource_id, ue.vm_id, ue.created, ue.resource_name, ue.template_id
                      from usage_event ue
                     where ue.type = 'VOLUME.CREATE' and ue.size = %s
                       and ue.created between %s and %s
                       and not exists (select 1 from volumes v where v.id = ue.resource_id)""",
                          (im["size"], created - datetime.timedelta(seconds=CREATE_LAG_MAX),
                           created + datetime.timedelta(seconds=CREATE_LAG_MIN)))
                cands = c.fetchall()
                tid = tmpl_ids.get(parent_img)
                if tid is not None:
                    cands = [x for x in cands if x["template_id"] == tid]
                if len(cands) == 1:
                    tr = {"vol_id": cands[0]["resource_id"], "vm_id": cands[0]["vm_id"], "match": "unique"}
                elif cands:
                    tr = {"match": f"ambiguous({len(cands)})"}
                else:
                    tr = {"match": "none"}
            im["trace"] = tr

        # usage_event has no index on resource_id: fetch each history in one pass.
        traced = [im for im in inv if (im.get("trace") or {}).get("vol_id")]
        vol_ids = sorted({im["trace"]["vol_id"] for im in traced})
        vm_ids = sorted({im["trace"]["vm_id"] for im in traced if im["trace"].get("vm_id")})
        vol_ev, vm_ev = {}, {}
        if vol_ids:
            c.execute(f"""select resource_id, type, created, resource_name from usage_event
                           where type in ('VOLUME.CREATE', 'VOLUME.DELETE')
                             and resource_id in ({",".join(["%s"] * len(vol_ids))})
                           order by created""", vol_ids)
            for e in c.fetchall():
                vol_ev.setdefault(e["resource_id"], []).append(e)
        if vm_ids:
            c.execute(f"""select resource_id, type, created, resource_name from usage_event
                           where type in ('VM.CREATE', 'VM.DESTROY')
                             and resource_id in ({",".join(["%s"] * len(vm_ids))})
                           order by created""", vm_ids)
            for e in c.fetchall():
                vm_ev.setdefault(e["resource_id"], []).append(e)
        for im in traced:
            tr = im["trace"]
            for e in vol_ev.get(tr["vol_id"], []):
                if e["type"] == "VOLUME.CREATE":
                    tr["vol_name"] = e["resource_name"]
                    tr["cs_created"] = str(e["created"])
                else:
                    tr["cs_deleted"] = str(e["created"])
            for e in vm_ev.get(tr.get("vm_id"), []):
                if e["type"] == "VM.CREATE":
                    tr["vm_name"] = e["resource_name"]
                else:
                    tr["vm_destroyed"] = str(e["created"])


def mark_in_flight(inv, min_age_minutes):
    """Reclassify leaked images that may just be mid-create or mid-delete.

    CloudStack records VOLUME.DELETE and marks the row removed a minute or so
    before the agent actually removes the RBD image, and a fresh clone exists
    briefly before its volume row points at it.
    """
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(minutes=min_age_minutes)
    for im in inv:
        if im["class"] not in LEAKED:
            continue
        tr = im.get("trace") or {}
        removed = (im.get("volume") or {}).get("removed")
        stamps = [im.get("create_ts"), tr.get("cs_deleted"), str(removed) if removed else None]
        if any(t and datetime.datetime.fromisoformat(t[:19]) > cutoff for t in stamps):
            im["class"] = "IN_FLIGHT"


def savings(im):
    dp = im["cs_pool"]["data_pool"]
    if not im.get("misplaced") or not dp:
        return 0
    return im["used"] * (raw_factor(im["data_pool"]) - raw_factor(dp))


def week_of(ts):
    """Monday of the week an 'YYYY-MM-DD HH:MM:SS' timestamp falls in."""
    d = datetime.date.fromisoformat(ts[:10])
    return (d - datetime.timedelta(days=d.weekday())).isoformat()


def print_timeline(inv):
    """Per-week counts, to tell a historic problem from one that is still happening.

    Leaked images are bucketed by RBD creation and by the VOLUME.DELETE that
    CloudStack recorded (when it believed the image was gone); misplaced live
    volumes by creation.
    """
    series = {
        "leaked:created": [i["create_ts"] for i in inv if i["class"] in LEAKED and i.get("create_ts")],
        "leaked:cs_deleted": [i["trace"]["cs_deleted"] for i in inv
                              if i["class"] in LEAKED and (i.get("trace") or {}).get("cs_deleted")],
        "misplaced:created": [i["create_ts"] for i in inv
                              if i.get("misplaced") and i["class"] == "VOLUME" and i.get("create_ts")],
        "correct:created": [i["create_ts"] for i in inv
                            if i["class"] == "VOLUME" and not i.get("misplaced")
                            and i["cs_pool"]["data_pool"] and i.get("create_ts")],
    }
    weeks = sorted({week_of(t) for ts in series.values() for t in ts})
    print()
    print("per-week counts (week starting Monday)")
    print(f"{'WEEK':10} " + " ".join(f"{k:>18}" for k in series))
    for w in weeks:
        print(f"{w:10} " + " ".join(f"{sum(1 for t in ts if week_of(t) == w):18}" for ts in series.values()))
    for k, ts in series.items():
        if ts:
            print(f"  latest {k}: {max(ts)[:19]}")


def json_default(o):
    if isinstance(o, (datetime.datetime, datetime.date)):
        return o.isoformat()
    return str(o)


def cmd_inventory(args):
    conn = db_connect(args)
    with rados.Rados(conffile=CEPH_CONF) as cluster:
        inv = build_inventory(conn, cluster)
    if not args.no_trace:
        log("tracing leaked images through usage_event")
        trace_usage(conn, inv)
    mark_in_flight(inv, args.min_age)
    if args.json:
        with open(args.json, "w") as f:
            json.dump(inv, f, default=json_default, indent=1)
        log(f"wrote {args.json}")

    # Summary per pool/class.
    print()
    print(f"{'POOL':20} {'CLASS':24} {'IMAGES':>6} {'WATCHED':>7} {'MISPLACED':>9} {'USED':>9} {'PROVISIONED':>11} {'RAW SAVING':>10}")
    groups = {}
    for im in inv:
        groups.setdefault((im["pool"], im["class"]), []).append(im)
    for (pool, cls), ims in sorted(groups.items()):
        print(f"{pool:20} {cls:24} {len(ims):6} {sum(1 for i in ims if i.get('watchers')):7} "
              f"{sum(1 for i in ims if i.get('misplaced')):9} {fmt_bytes(sum(i.get('used', 0) for i in ims)):>9} "
              f"{fmt_bytes(sum(i.get('size', 0) for i in ims)):>11} {fmt_bytes(sum(savings(i) for i in ims)):>10}")

    want = set(args.show or ["misplaced"])
    rows = []
    for im in inv:
        show = ("all" in want
                or ("misplaced" in want and im.get("misplaced") and im["class"] == "VOLUME")
                or ("leaked" in want and im["class"] in LEAKED + ("TEMPLATE_REMOVED",))
                or ("odd" in want and im["class"] in ("IN_USE_UNKNOWN", "PARENT_UNKNOWN", "VOLUME_POOL_MISMATCH",
                                                      "VOLUME_PENDING", "IN_FLIGHT", "CSI")))
        if show:
            rows.append(im)
    rows.sort(key=lambda i: (i["class"], -(i.get("used") or 0)))
    if rows:
        print()
        print(f"{'CLASS':22} {'IMAGE':45} {'USED':>7} {'PROV':>7} {'W':>1} {'S':>2} {'VM':30} {'VMSTATE':8} "
              f"{'TYPE':8} {'ACCOUNT':15} {'CREATED':16} {'ACCESSED':16} {'CS_DELETED':16} {'MATCH':13} PARENT")
        for im in rows:
            v = im.get("volume") or {}
            tr = im.get("trace") or {}
            vm = (v.get("vm_name") or tr.get("vm_name") or (im.get("template") or {}).get("tmpl_name") or "")
            removed = tr.get("cs_deleted") or v.get("removed")
            print(f"{im['class']:22} {im['pool'] + '/' + im['name']:45} {fmt_bytes(im.get('used')):>7} "
                  f"{fmt_bytes(im.get('size')):>7} {im.get('watchers', 0):1} {len(im.get('snaps', [])):2} "
                  f"{vm[:30]:30} {('Expunged' if v.get('vm_removed') else v.get('vm_state') or '')[:8]:8} "
                  f"{(v.get('volume_type') or '')[:8]:8} "
                  f"{(v.get('account_name') or '')[:15]:15} {im.get('create_ts', '')[:16]:16} "
                  f"{im.get('access_ts', '')[:16]:16} {str(removed)[:16] if removed else '':16} "
                  f"{tr.get('match', ''):13} {im.get('parent') or ''}")
    if args.timeline:
        print_timeline(inv)
    mis = [i for i in inv if i.get("misplaced") and i["class"] == "VOLUME"]
    print()
    print(f"misplaced live volumes: {len(mis)}, consumed {fmt_bytes(sum(i['used'] for i in mis))}, "
          f"raw capacity reclaimed by moving them: {fmt_bytes(sum(savings(i) for i in mis))}")
    leaked = [i for i in inv if i["class"] in LEAKED]
    print(f"leaked images (no live CloudStack reference, no watchers): {len(leaked)}, consumed "
          f"{fmt_bytes(sum(i['used'] for i in leaked))}, raw "
          f"{fmt_bytes(sum(i['used'] * raw_factor(i['data_pool']) for i in leaked))}")


# ------------------------------------------------------------------- CloudStack


def cmk(*params):
    p = run(["cmk", "-o", "json", *params], check=False, timeout=3600)
    out = p.stdout.strip()
    if p.returncode != 0 or out.startswith("Error") or "errortext" in out:
        raise RuntimeError(f"cmk {' '.join(params)}: {(out or p.stderr).strip()}")
    return json.loads(out) if out.startswith("{") else {}


def vm_state(vm_uuid):
    r = cmk("list", "virtualmachines", f"id={vm_uuid}", "listall=true", "filter=id,name,state,hostname")
    vms = r.get("virtualmachine", [])
    return vms[0] if vms else None


def wait_vm_state(vm_uuid, want, timeout):
    deadline = time.time() + timeout
    while True:
        vm = vm_state(vm_uuid)
        if vm and vm["state"] == want:
            return vm
        if time.time() > deadline:
            raise RuntimeError(f"VM {vm_uuid} did not reach {want} (now {vm and vm['state']})")
        time.sleep(5)


# -------------------------------------------------------------------- Migration


def wait_unwatched(spec, timeout):
    deadline = time.time() + timeout
    while True:
        w = rbd_status(spec).get("watchers", [])
        if not w:
            return
        if time.time() > deadline:
            raise RuntimeError(f"{spec} still has watchers: {w}")
        time.sleep(5)


def image_fingerprint(spec):
    i = rbd_info(spec)
    snaps = json.loads(run(["rbd", "snap", "ls", "--format", "json", spec]).stdout)
    parent = i.get("parent") or {}
    return {
        "size": i["size"],
        "data_pool": i.get("data_pool"),
        "parent": (parent.get("pool"), parent.get("image"), parent.get("snapshot")) if parent else None,
        "snaps": sorted((s["name"], s["size"]) for s in snaps),
    }


def write_status(**kw):
    """Update the live status and rewrite status.txt (atomic replace, so `watch cat` never sees half a file)."""
    if not STATUS:
        return
    STATUS.update(kw)
    st = STATUS
    now = time.time()
    elapsed = now - st["started"]
    done_bytes = st["bytes_done"] + st.get("unit_bytes", 0) * st.get("pct", 0) / 100
    rate = done_bytes / elapsed if elapsed > 0 else 0
    eta = (st["bytes_total"] - done_bytes) / rate if rate > 0 else None
    fmt_t = lambda t: str(datetime.timedelta(seconds=int(t))) if t is not None else "-"
    lines = [
        f"updated   {datetime.datetime.now():%Y-%m-%d %H:%M:%S}",
        f"progress  VM {st['unit_n']}/{st['units_total']}   done {st['units_done']}   failed {st['units_failed']}"
        f"   skipped {st['units_skipped']}",
        f"data      {fmt_bytes(done_bytes)} / {fmt_bytes(st['bytes_total'])} "
        f"({100 * done_bytes / st['bytes_total'] if st['bytes_total'] else 100:.1f}%)",
        f"elapsed   {fmt_t(elapsed)}   eta {fmt_t(eta)}",
        "",
        f"current   {st.get('vm') or '-'}",
        f"image     {st.get('image') or '-'}  ({fmt_bytes(st.get('unit_bytes'))} used)",
        f"phase     {st.get('phase') or '-'}   copy {st.get('pct', 0)}%",
        "",
        "recent:",
        *[f"  {r}" for r in st["recent"][-15:]],
    ]
    tmp = st["path"] + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, st["path"])


def migration_execute(spec):
    """`rbd migration execute` with its progress meter parsed into the live status."""
    p = subprocess.Popen(["rbd", "migration", "execute", spec], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, start_new_session=True)
    buf, last, tail = b"", -1, []
    while True:
        chunk = p.stdout.read(256)
        if not chunk:
            break
        buf += chunk
        *parts, buf = re.split(rb"[\r\n]", buf)
        for part in parts:
            text = part.decode(errors="replace").strip()
            if not text:
                continue
            m = RE_PCT.search(text)
            if m:
                pct = int(m.group(1))
                if pct != last:
                    last = pct
                    write_status(pct=pct)
                    if pct % 10 == 0:
                        log(f"  {spec}: copy {pct}%")
            else:
                tail.append(text)
    rc = p.wait()
    if rc != 0:
        raise RuntimeError(f"rbd migration execute {spec} failed rc={rc}: {' '.join(tail[-5:])}")


def migrate_image(spec, data_pool, journal):
    """In-place `rbd migration` of one closed image onto data_pool. Rolls back on failure."""
    before = image_fingerprint(spec)
    if before["data_pool"] == data_pool:
        log(f"  {spec}: already on {data_pool}")
        return
    if rbd_status(spec).get("migration"):
        raise RuntimeError(f"{spec} already has a migration in progress; resolve it by hand")
    t0 = time.time()
    journal("prepare", image=spec)
    try:
        write_status(phase="preparing", image=spec, pct=0)
        run(["rbd", "migration", "prepare", "--data-pool", data_pool, spec, spec])
        log(f"  {spec}: prepared, copying")
        write_status(phase="copying")
        migration_execute(spec)
        journal("executed", image=spec, secs=round(time.time() - t0))
        write_status(phase="committing", pct=100)
        run(["rbd", "migration", "commit", "--no-progress", spec])
    except Exception as e:
        log(f"  {spec}: FAILED ({e}); aborting migration")
        journal("failed", image=spec, error=str(e))
        try:
            if rbd_status(spec).get("migration"):
                run(["rbd", "migration", "abort", "--no-progress", spec])
            restored = image_fingerprint(spec)
        except Exception as abort_err:
            journal("abort_failed", image=spec, error=str(abort_err))
            raise UnsafeState(f"{spec}: migration failed ({e}) and abort failed ({abort_err})") from e
        if restored != before:
            journal("abort_mismatch", image=spec, before=before, after=restored)
            raise UnsafeState(f"{spec}: abort left the image different from before: {before} vs {restored}") from e
        journal("aborted", image=spec)
        raise
    after = image_fingerprint(spec)
    expect = dict(before, data_pool=data_pool)
    if after != expect:
        journal("verify_failed", image=spec, expected=expect, got=after)
        raise UnsafeState(f"{spec}: post-migration check failed: expected {expect}, got {after}")
    secs = time.time() - t0
    journal("committed", image=spec, secs=round(secs))
    log(f"  {spec}: done in {secs:.0f}s, data now in {data_pool}")


def rbd_exists(spec):
    return run(["rbd", "info", "--format", "json", spec], check=False).returncode == 0


def relocate_checks(conn, im, dest):
    """Pre-flight for moving one closed image: returns the facts both modes need."""
    src = f"{im['pool']}/{im['name']}"
    dst = f"{dest['path']}/{im['name']}"
    vol = im["volume"]
    # The inventory can be hours old by now: re-read the row and refuse if it moved,
    # was detached/re-attached, changed state or was removed in the meantime.
    ident = expected_identity(im)
    fresh = db_volume_identity(conn, vol["id"])
    if fresh != ident:
        raise RuntimeError(f"volume row {vol['id']} changed since inventory: expected {ident}, now {fresh}")
    before = image_fingerprint(src)
    if rbd_status(src).get("migration"):
        raise RuntimeError(f"{src} already has a migration in progress; resolve it by hand")
    if rbd_exists(dst):
        raise RuntimeError(f"{dst} already exists; refusing to overwrite")
    return {"src": src, "dst": dst, "vol": vol, "src_pool_id": im["cs_pool"]["id"], "ident": ident,
            "before": before, "flatten": before["parent"] is not None and not before["snaps"]}


def prepare_cmd(st, dest):
    cmd = ["rbd", "migration", "prepare"]
    if dest["data_pool"]:
        cmd += ["--data-pool", dest["data_pool"]]
    if st["flatten"]:
        cmd.append("--flatten")
    return cmd + [st["src"], st["dst"]]


def expected_after(st, dest):
    b = st["before"]
    return dict(b, data_pool=dest["data_pool"], parent=None if st["flatten"] else b["parent"])


def sparsify(dst, journal):
    """Flattening copies the parent's unallocated ranges as zero-filled objects
    (measured: 9.2G of template data became 15G); give them back. The image is
    already committed and correct either way, so a failure here is only logged.
    Works on an open image too: librbd hands the request to the lock owner."""
    write_status(phase="sparsifying")
    t1 = time.time()
    p = run(["rbd", "sparsify", "--no-progress", dst], check=False)
    if p.returncode == 0:
        journal("sparsified", image=dst, secs=round(time.time() - t1))
        log(f"  {dst}: sparsified in {time.time() - t1:.0f}s")
    else:
        journal("sparsify_failed", image=dst, error=(p.stderr or p.stdout).strip())
        log(f"  WARNING: rbd sparsify {dst} failed ({(p.stderr or p.stdout).strip()}); "
            f"image is fine, rerun `rbd sparsify {dst}` later to reclaim zeroed space")


def abort_prepared(st, journal, why):
    """Undo a prepare that no client has opened yet. Raises UnsafeState unless the
    source is back exactly as it was and the destination is gone."""
    src, dst, before = st["src"], st["dst"], st["before"]
    try:
        if rbd_status(dst).get("migration") or rbd_status(src).get("migration"):
            run(["rbd", "migration", "abort", "--no-progress", dst])
        restored = image_fingerprint(src)
        dst_left = rbd_exists(dst)
    except Exception as abort_err:
        journal("abort_failed", image=src, error=str(abort_err))
        raise UnsafeState(f"{src}: {why} and abort failed ({abort_err})")
    if restored != before or dst_left:
        journal("abort_mismatch", image=src, before=before, after=restored, dst_left=dst_left)
        raise UnsafeState(f"{src}: {why}; abort did not restore the source cleanly "
                          f"(before {before}, after {restored}, {dst} left={dst_left})")
    journal("aborted", image=src)


class LiveIncomplete(RuntimeError):
    """A live copy failed after the VM was started on the destination. The VM keeps
    working (librbd reads through to the source) but the copy must be finished by hand.
    Never abort it: the VM has written to the destination and abort would discard that."""


def relocate_live_prepare(conn, im, dest, journal):
    """Live mode, VM stopped: link source -> destination and repoint the volume row,
    so the VM can start on the destination while the data is still being copied.
    Returns a finisher that runs the copy, commit, sparsify and checks afterwards."""
    st = relocate_checks(conn, im, dest)
    src, dst, vol = st["src"], st["dst"], st["vol"]
    fix_sql = f"UPDATE volumes SET pool_id={dest['id']}, last_pool_id={st['src_pool_id']} WHERE id={vol['id']};"
    journal("prepare", image=src, dest=dst, flatten=st["flatten"], volume_id=vol["id"], live=True,
            src_pool_id=st["src_pool_id"], dest_pool_id=dest["id"])
    write_status(phase="preparing (live)", image=src, pct=0)
    try:
        run(prepare_cmd(st, dest))
    except Exception as e:
        journal("failed", image=src, error=str(e))
        abort_prepared(st, journal, f"prepare failed ({e})")
        raise
    # Prove the link before telling CloudStack: the destination must exist and be the
    # target of a migration from exactly this source.
    mig = rbd_status(dst).get("migration") or {}
    if mig.get("source_image_name") != im["name"] or mig.get("dest_image_name") != im["name"]:
        journal("failed", image=src, error=f"unexpected migration status {mig}")
        abort_prepared(st, journal, f"prepared link looks wrong ({mig})")
        raise RuntimeError(f"{dst}: unexpected migration status after prepare: {mig}")
    try:
        n = db_set_volume_pool(conn, st["ident"], dest["id"])
        if n != 1:
            raise RuntimeError(f"{n} rows matched, expected 1 (rolled back; row now "
                               f"{db_volume_identity(conn, vol['id'])})")
    except Exception as e:
        journal("db_update_failed", image=src, error=str(e), fix_sql=fix_sql)
        abort_prepared(st, journal, f"DB update failed ({e})")
        raise RuntimeError(f"{src}: DB update failed ({e}); migration aborted, source restored") from e
    journal("db_updated", image=src, dest=dst)
    log(f"  {src} -> {dst}: prepared{' (flatten)' if st['flatten'] else ''}, volume row now in "
        f"{dest['name']}; copy runs after the VM is started")

    def finish():
        t0 = time.time()
        resume = f"`rbd migration execute {dst} && rbd migration commit {dst}`"
        try:
            write_status(phase="copying (VM up)", image=src, pct=0)
            migration_execute(dst)
            journal("executed", image=src, secs=round(time.time() - t0))
            write_status(phase="committing", pct=100)
            run(["rbd", "migration", "commit", "--no-progress", dst])
        except Exception as e:
            journal("live_incomplete", image=src, error=str(e), resume=resume)
            raise LiveIncomplete(f"{dst}: live copy did not finish ({e}). The VM is using {dst} and "
                                 f"reads through to {src}, so it keeps working, but DO NOT abort "
                                 f"(that would discard what it has written). Finish with {resume}") from e
        if st["flatten"]:
            sparsify(dst, journal)
        after, expect = image_fingerprint(dst), expected_after(st, dest)
        src_left = rbd_exists(src)
        if after != expect or src_left:
            # The data is committed and in use; nothing to undo, only to look at.
            journal("verify_failed", image=src, expected=expect, got=after, src_left=src_left)
            raise LiveIncomplete(f"{dst}: committed, but the post-check differs: expected {expect}, "
                                 f"got {after}, source still present: {src_left}")
        journal("committed", image=src, dest=dst, secs=round(time.time() - t0), live=True)
        log(f"  {src} -> {dst}: live copy done in {time.time() - t0:.0f}s, volume {vol['uuid']} "
            f"now in pool {dest['name']}")
    return finish


def relocate_image(conn, im, dest, journal):
    """Move one closed image into another CloudStack pool and repoint its volume row.

    `rbd migration prepare src dst` links the two, `execute` copies, `commit`
    removes the source. A template clone is flattened on the way (unless it has
    snapshots) so it does not keep depending on the template copy in the old
    pool. Rolls back on any failure before commit. A failure after commit
    (verify or DB update) is UnsafeState: the VM is left stopped.
    """
    st = relocate_checks(conn, im, dest)
    src, dst, vol, src_pool_id, ident, before, flatten = (
        st[k] for k in ("src", "dst", "vol", "src_pool_id", "ident", "before", "flatten"))
    t0 = time.time()
    journal("prepare", image=src, dest=dst, flatten=flatten, volume_id=vol["id"],
            src_pool_id=src_pool_id, dest_pool_id=dest["id"])
    try:
        write_status(phase="preparing", image=src, pct=0)
        run(prepare_cmd(st, dest))
        log(f"  {src} -> {dst}: prepared{' (flatten)' if flatten else ''}, copying")
        write_status(phase="copying")
        migration_execute(dst)
        journal("executed", image=src, secs=round(time.time() - t0))
        write_status(phase="committing", pct=100)
        run(["rbd", "migration", "commit", "--no-progress", dst])
    except Exception as e:
        log(f"  {src}: FAILED ({e}); aborting migration")
        journal("failed", image=src, error=str(e))
        try:
            if rbd_status(dst).get("migration") or rbd_status(src).get("migration"):
                run(["rbd", "migration", "abort", "--no-progress", dst])
            restored = image_fingerprint(src)
            dst_left = rbd_exists(dst)
        except Exception as abort_err:
            journal("abort_failed", image=src, error=str(abort_err))
            raise UnsafeState(f"{src}: migration failed ({e}) and abort failed ({abort_err})") from e
        if restored != before or dst_left:
            journal("abort_mismatch", image=src, before=before, after=restored, dst_left=dst_left)
            raise UnsafeState(f"{src}: abort did not restore the source cleanly "
                              f"(before {before}, after {restored}, {dst} left={dst_left})") from e
        journal("aborted", image=src)
        raise
    if flatten:
        sparsify(dst, journal)
    after = image_fingerprint(dst)
    expect = expected_after(st, dest)
    fix_sql = f"UPDATE volumes SET pool_id={dest['id']}, last_pool_id={src_pool_id} WHERE id={vol['id']};"
    if after != expect or rbd_exists(src):
        journal("verify_failed", image=src, expected=expect, got=after)
        raise UnsafeState(f"{dst}: post-migration check failed: expected {expect}, got {after} "
                          f"(source still present: {rbd_exists(src)}). DB not updated; once the "
                          f"image is confirmed good: {fix_sql}")
    try:
        n = db_set_volume_pool(conn, ident, dest["id"])
        if n != 1:
            raise RuntimeError(f"{n} rows matched, expected 1 (rolled back; row now "
                               f"{db_volume_identity(conn, vol['id'])})")
    except Exception as e:
        journal("db_update_failed", image=src, error=str(e), fix_sql=fix_sql)
        raise UnsafeState(f"{src} is now {dst} but the DB update failed ({e}); the VM cannot "
                          f"start until fixed with: {fix_sql}") from e
    secs = time.time() - t0
    journal("committed", image=src, dest=dst, secs=round(secs))
    log(f"  {src} -> {dst}: done in {secs:.0f}s, volume {vol['uuid']} now in pool {dest['name']}")


SNAPSHOT_BLOCK = "snapshots"  # skip-reason prefix that --delete-snapshots may lift


def snapshot_plan(conn, u):
    """What --delete-snapshots would delete for one unit: VM snapshots, then volume snapshots."""
    vm_id = u["images"][0]["volume"]["vm_id"] if u["kind"] == "vm" else None
    vms = db_vm_snapshots(conn, vm_id) if vm_id else []
    vols = [(im, s) for im in u["images"] if im.get("delete_snapshots")
            for s in db_volume_snapshots(conn, im["volume"]["id"])]
    return vms, vols


def delete_unit_snapshots(conn, u, journal):
    """Delete a developer unit's snapshots through the CloudStack API, then prove they are gone.

    Runs before the VM is stopped. Any leftover (DB primary-store ref, VM snapshot or
    rbd snapshot) fails the unit so the VM is never stopped or moved.
    """
    if u.get("protected") or not any(im.get("delete_snapshots") for im in u["images"]):
        return
    write_status(phase="deleting snapshots")
    vms, _ = snapshot_plan(conn, u)
    for vs in vms:
        log(f"  deleting VM snapshot {vs['name']} ({vs['uuid']}, {vs['state']}, {vs['created']})")
        journal("delete_vm_snapshot", uuid=vs["uuid"], name=vs["name"])
        cmk("delete", "vmsnapshot", f"vmsnapshotid={vs['uuid']}")
    # VM-snapshot members go with their VM snapshot; re-list what is still there.
    _, vols = snapshot_plan(conn, u)
    for im, s in vols:
        log(f"  deleting snapshot {s['name']} ({s['uuid']}) of {im['volume']['uuid']}")
        journal("delete_snapshot", uuid=s["uuid"], name=s["name"], volume=im["volume"]["uuid"])
        cmk("delete", "snapshot", f"id={s['uuid']}")
    deadline = time.time() + 300
    while True:
        left_vm, left_vol = snapshot_plan(conn, u)
        primary = db_primary_snapshot_volumes(conn)
        left_rbd = {f"{im['pool']}/{im['name']}": [s["name"] for s in json.loads(run(
                        ["rbd", "snap", "ls", "--format", "json", f"{im['pool']}/{im['name']}"]).stdout)]
                    for im in u["images"]}
        left_rbd = {k: v for k, v in left_rbd.items() if v}
        left_primary = [im["volume"]["id"] for im in u["images"] if im["volume"]["id"] in primary]
        if not (left_vm or left_vol or left_rbd or left_primary):
            journal("snapshots_deleted")
            log("  all snapshots deleted")
            return
        if time.time() > deadline:
            raise RuntimeError(f"snapshots still present after delete: vm={[s['uuid'] for s in left_vm]} "
                               f"volume={[s['uuid'] for _, s in left_vol]} rbd={left_rbd} "
                               f"primary-refs={left_primary}")
        time.sleep(5)


def build_relocate_units(inv, args, dest, k8s_vms, snap_vols, vmsnap_vms):
    """Units of work for `relocate`, split into developer units and protected ones.

    Protected = owned by a project (core infrastructure) or a Kubernetes node.
    Those only run when selected with --vm, and then one per run.
    """
    units, skipped = {}, []
    for im in inv:
        if im["class"] != "VOLUME" or im["cs_pool"]["id"] == dest["id"]:
            continue
        if args.source_pool and im["cs_pool"]["name"] not in args.source_pool:
            continue
        v = im["volume"]
        attached = v["vm_id"] and v["vm_removed"] is None
        why = None
        if im.get("live_volume_rows") != 1:
            why = f"{im.get('live_volume_rows')} live volume rows reference this image"
        elif v["state"] != "Ready":
            why = f"volume state {v['state']}"
        elif im["children"]:
            why = f"has {im['children']} clone children"
        elif attached and v["vm_type"] != "User":
            why = f"attached to {v['vm_type']} {v['vm_name']}"
        elif attached and v["vm_state"] not in ("Running", "Stopped"):
            why = f"VM is {v['vm_state']}"
        if why:
            skipped.append((im, why))
            continue
        # Snapshot blocks are checked last: --delete-snapshots can lift them, but only
        # for developer units (decided once the whole unit is known, below).
        snap_why = None
        if im["snaps"] or v["id"] in snap_vols:
            snap_why = f"{SNAPSHOT_BLOCK} ({len(im['snaps'])} rbd, primary-store refs: {v['id'] in snap_vols})"
        elif attached and v["vm_id"] in vmsnap_vms:
            snap_why = f"{SNAPSHOT_BLOCK} (VM has VM snapshots)"
        if snap_why and not args.delete_snapshots:
            skipped.append((im, f"has {snap_why}; use --delete-snapshots"))
            continue
        im["delete_snapshots"] = bool(snap_why)
        key = ("vm", v["vm_uuid"]) if attached else ("volume", v["uuid"])
        u = units.setdefault(key, {
            "kind": key[0], "id": key[1], "vm_name": v["vm_name"] if attached else None,
            "vm_state": v["vm_state"] if attached else None, "account": v["account_name"],
            "project": v["project_name"], "protected": None, "reasons": set(), "images": []})
        u["images"].append(im)
        # Protected if ANY volume, or the VM itself, is project-owned, or it is a k8s node.
        if v["account_type"] == ACCOUNT_TYPE_PROJECT:
            u["reasons"].add("project " + (v["project_name"] or v["account_name"]))
        if attached and v["vm_account_type"] == ACCOUNT_TYPE_PROJECT:
            u["reasons"].add("project-owned VM")
        if attached and (v["vm_id"] in k8s_vms or (v["vm_name"] or "").startswith(K8S_NAME_PREFIX)):
            u["reasons"].add(f"Kubernetes {k8s_vms.get(v['vm_id'], 'node')}")
    units = list(units.values())
    for u in units:
        u["protected"] = ", ".join(sorted(u["reasons"])) or None
        if u["protected"]:
            # Never delete snapshots of core infrastructure: those volumes stay put.
            for im in [i for i in u["images"] if i.get("delete_snapshots")]:
                u["images"].remove(im)
                skipped.append((im, f"has {SNAPSHOT_BLOCK} and is protected ({u['protected']}); "
                                    "--delete-snapshots never applies to protected VMs"))
    units = [u for u in units if u["images"]]
    for u in units:
        # A VM's skipped volumes are not moved; say so instead of half-migrating silently.
        u["left_behind"] = [im for im, _ in skipped if u["kind"] == "vm"
                            and (im.get("volume") or {}).get("vm_uuid") == u["id"]]
    order = {"used": lambda u: sum(i["used"] for i in u["images"]),
             "name": lambda u: (u["vm_name"] or "", u["id"])}[args.order]
    units.sort(key=order)
    if args.vm:
        chosen = []
        for want in args.vm:
            hits = [u for u in units if want in (u["id"], u["vm_name"])
                    or any(want in (i["name"], i["volume"]["uuid"]) for i in u["images"])]
            if len(hits) != 1:
                sys.exit(f"--vm {want!r} matched {len(hits)} units (need exactly 1; use the uuid; "
                         "a VM whose volumes are all skipped matches 0, see the skip lines above): "
                         + "; ".join(f"{h['vm_name']} {h['id']} ({h['account']})" for h in hits))
            if hits[0] not in chosen:
                chosen.append(hits[0])
        if any(u["protected"] for u in chosen) and len(chosen) != 1:
            sys.exit(f"--vm selected {len(chosen)} units including protected ones; "
                     "project/Kubernetes VMs are relocated one per run")
        return chosen, [], skipped
    developer = [u for u in units if not u["protected"]]
    if args.skip_stopped:
        developer = [u for u in developer if u["kind"] != "vm" or u["vm_state"] == "Running"]
    return developer, [u for u in units if u["protected"]], skipped


def build_units(inv, args, k8s_vms):
    """Group misplaced live volumes into units of work: one per VM, one per detached volume."""
    units = {}
    skipped = []
    for im in inv:
        if not (im.get("misplaced") and im["class"] == "VOLUME"):
            continue
        v = im["volume"]
        if v["state"] != "Ready":
            skipped.append((im, f"volume state {v['state']}"))
            continue
        if im["children"]:
            skipped.append((im, f"has {im['children']} clone children"))
            continue
        if not args.include_protected:
            if v["vm_id"] in k8s_vms or (v["vm_name"] or "").startswith(K8S_NAME_PREFIX):
                skipped.append((im, f"Kubernetes node ({k8s_vms.get(v['vm_id'], 'by name')}), "
                                    "needs --include-protected"))
                continue
            if (v["account_name"] or "").startswith(EXCLUDED_ACCOUNT_PREFIXES):
                skipped.append((im, f"account {v['account_name']} is excluded, needs --include-protected"))
                continue
        if v["vm_id"] and v["vm_removed"] is None:
            if v["vm_type"] != "User":
                skipped.append((im, f"attached to {v['vm_type']} {v['vm_name']}"))
                continue
            key = ("vm", v["vm_uuid"])
        else:
            key = ("volume", v["uuid"])
        u = units.setdefault(key, {"kind": key[0], "id": key[1], "vm_name": v["vm_name"],
                                   "vm_state": v["vm_state"], "account": v["account_name"], "images": []})
        u["images"].append(im)
    units = list(units.values())
    if args.vm:
        sel = set(args.vm)
        units = [u for u in units if u["id"] in sel or (u["vm_name"] in sel)
                 or any(i["name"] in sel or i["volume"]["uuid"] in sel for i in u["images"])]
    elif args.skip_stopped:
        units = [u for u in units if u["kind"] != "vm" or u["vm_state"] == "Running"]
    order = {"used": lambda u: sum(i["used"] for i in u["images"]),
             "name": lambda u: (u["vm_name"] or "", u["id"])}[args.order]
    units.sort(key=order)
    return units, skipped


def describe(u):
    who = f"VM {u['vm_name']} ({u['id']}) [{u['vm_state']}]" if u["kind"] == "vm" else f"detached volume {u['id']}"
    lines = [f"{who}  account={u['account']}" + (f"  PROTECTED: {u['protected']}" if u.get("protected") else "")]
    for im in u["images"]:
        v = im["volume"]
        lines.append(f"    {v['volume_type']:8} {im['pool']}/{im['name']}  used={fmt_bytes(im['used'])} "
                     f"size={fmt_bytes(im['size'])} snaps={len(im['snaps'])} data_pool={im['data_pool']}")
    for im in u.get("left_behind", []):
        lines.append(f"    (stays) {im['pool']}/{im['name']}  skipped, see the skip list")
    return "\n".join(lines)


def capacity_ok(data_pool, need):
    df = json.loads(run(["ceph", "df", "--format", "json"]).stdout)
    for p in df["pools"]:
        if p["name"] == data_pool:
            avail = p["stats"]["max_avail"]
            if avail < need * 1.25:
                raise RuntimeError(f"{data_pool} max_avail {fmt_bytes(avail)} too low for {fmt_bytes(need)}")
            return avail
    raise RuntimeError(f"data pool {data_pool} not found in ceph df")


def health_ok():
    h = json.loads(run(["ceph", "health", "--format", "json"]).stdout)
    if h["status"] == "HEALTH_ERR":
        raise RuntimeError(f"cluster is HEALTH_ERR: {list(h.get('checks', {}))}")


def process_unit(u, args, journal, move, prepare=None):
    if prepare:
        prepare(u, journal)  # before anything is stopped; a failure leaves the VM untouched
    was_running = False
    if u["kind"] == "vm":
        vm = vm_state(u["id"])
        if vm is None:
            raise RuntimeError("VM no longer listed by CloudStack")
        if vm["state"] not in ("Running", "Stopped"):
            raise RuntimeError(f"VM is {vm['state']}; only Running or Stopped VMs are handled")
        was_running = vm["state"] == "Running"
    failures = []
    unsafe = False
    # Live mode: move() links the image and returns a finisher that copies it after the
    # VM is back up. Offline mode: move() does everything and returns None.
    finishers = []
    try:
        try:
            if was_running:
                log(f"  stopping {u['vm_name']} (graceful) on {vm.get('hostname')}")
                write_status(phase="stopping VM")
                journal("stopping")
                cmk("stop", "virtualmachine", f"id={u['id']}", "forced=false")
                wait_vm_state(u["id"], "Stopped", args.stop_timeout)
                journal("stopped")
            for im in u["images"]:
                spec = f"{im['pool']}/{im['name']}"
                wait_unwatched(spec, args.unwatch_timeout)
                try:
                    fin = move(im, journal)
                    if fin:
                        finishers.append((spec, fin))
                except UnsafeState as e:
                    unsafe = True
                    failures.append((spec, e))
                    break
                except Exception as e:
                    failures.append((spec, e))
                    break  # leave the rest of this VM's volumes alone
        finally:
            if unsafe:
                log(f"  !!! {u['vm_name'] or u['id']} LEFT STOPPED: an image needs manual attention "
                    f"(rbd status / rbd migration abort). Do not start it until resolved.")
                journal("left_stopped_unsafe")
            elif was_running:
                vm = vm_state(u["id"])
                if vm and vm["state"] == "Stopped":
                    log(f"  starting {u['vm_name']}")
                    write_status(phase="starting VM")
                    journal("starting")
                    cmk("start", "virtualmachine", f"id={u['id']}")
                    vm = wait_vm_state(u["id"], "Running", args.start_timeout)
                    journal("running", host=vm.get("hostname"))
                    log(f"  {u['vm_name']} running on {vm.get('hostname')}")
                else:
                    log(f"  WARNING: {u['vm_name']} is {vm and vm['state']}, not starting it")
    except Exception as e:
        if not finishers:
            raise
        # A linked image must still be copied even if the stop/start step failed:
        # it is safe with or without a client, and leaving it half-done is not.
        failures.insert(0, ("vm", e))
    for spec, fin in finishers:
        try:
            fin()
        except Exception as e:
            failures.append((spec, e))
    if failures:
        raise RuntimeError("; ".join(f"{s}: {e}" for s, e in failures))


def on_sigint(signum, frame):
    global _stop_requested
    if _stop_requested:
        log("second Ctrl-C ignored while a VM is in flight; it will be restored before exit")
        return
    _stop_requested = True
    log("Ctrl-C: finishing the current VM, then stopping")


def cmd_migrate(args):
    conn = db_connect(args)
    health_ok()
    with rados.Rados(conffile=CEPH_CONF) as cluster:
        inv = build_inventory(conn, cluster)
    units, skipped = build_units(inv, args, db_k8s_vms(conn))
    for im, why in skipped:
        log(f"skip {im['pool']}/{im['name']} ({(im.get('volume') or {}).get('vm_name')}): {why}")
    total = sum(i["used"] for u in units for i in u["images"])
    log(f"{len(units)} unit(s) to migrate, {fmt_bytes(total)} consumed")
    if args.limit:
        units = units[:args.limit]
    if args.dry_run:
        for n, u in enumerate(units, 1):
            print(f"[{n}/{len(units)}] {describe(u)}")
        return
    run_units(units, args, "migrate",
              move=lambda im, j: migrate_image(f"{im['pool']}/{im['name']}", im["cs_pool"]["data_pool"], j),
              capacity_pool=lambda u: u["images"][0]["cs_pool"]["data_pool"])


def cmd_relocate(args):
    conn = db_connect(args)
    health_ok()
    pools = {p["name"]: p for p in db_rbd_pools(conn)}
    dest = pools.get(args.dest_pool)
    if dest is None:
        sys.exit(f"destination pool {args.dest_pool!r} is not a CloudStack RBD pool: {sorted(pools)}")
    for sp in args.source_pool or ():
        if sp not in pools or sp == args.dest_pool:
            sys.exit(f"bad --source-pool {sp!r}")
    with rados.Rados(conffile=CEPH_CONF) as cluster:
        inv = build_inventory(conn, cluster)
    units, protected, skipped = build_relocate_units(
        inv, args, dest, db_k8s_vms(conn), db_primary_snapshot_volumes(conn), db_vm_snapshot_vms(conn))
    for im, why in skipped:
        log(f"skip {im['pool']}/{im['name']} ({(im.get('volume') or {}).get('vm_name')}): {why}")
    total = sum(i["used"] for u in units for i in u["images"])
    log(f"destination {dest['name']} ({dest['path']}, data pool {dest['data_pool'] or 'none'}); "
        f"{len(units)} unit(s) to relocate, {fmt_bytes(total)} consumed")
    if args.limit:
        units = units[:args.limit]
    if args.dry_run or args.list_protected:
        # Prove the UPDATE's WHERE clause selects exactly one row for every planned volume.
        bad = []
        for u in units + protected:
            for im in u["images"]:
                n = db_count_identity(conn, expected_identity(im))
                if n != 1:
                    bad.append(f"{im['pool']}/{im['name']} (volume id {im['volume']['id']}): {n} rows")
        n_vols = sum(len(u["images"]) for u in units + protected)
        log(f"UPDATE WHERE check: {n_vols - len(bad)}/{n_vols} planned volumes match exactly 1 row")
        if bad:
            for b in bad:
                log(f"  WHERE MISMATCH {b}")
            sys.exit("refusing: some planned volumes do not match exactly one row")
        if not args.list_protected:
            for n, u in enumerate(units, 1):
                print(f"[{n}/{len(units)}] {describe(u)}")
                if any(im.get("delete_snapshots") for im in u["images"]):
                    vms, vols = snapshot_plan(conn, u)
                    for vs in vms:
                        print(f"    WOULD DELETE VM snapshot {vs['name']} ({vs['uuid']}, {vs['state']}, {vs['created']})")
                    for im, s in vols:
                        print(f"    WOULD DELETE snapshot {s['name']} ({s['uuid']}, {s['created']}) "
                              f"of {im['volume']['uuid']}")
        if protected:
            print()
            print(f"protected (project / Kubernetes), {len(protected)} unit(s), "
                  f"{fmt_bytes(sum(i['used'] for u in protected for i in u['images']))} consumed; "
                  "relocate one per run with --vm <name|uuid>:")
            for u in sorted(protected, key=lambda u: (u["protected"], u["vm_name"] or "")):
                print(f"  {describe(u)}")
        return
    mover = relocate_live_prepare if args.live else relocate_image
    run_units(units, args, "relocate",
              move=lambda im, j: mover(conn, im, dest, j),
              capacity_pool=lambda u: dest["data_pool"] or dest["path"],
              extra_bytes=lambda u: sum(i["size"] for i in u["images"] if i.get("parent")),
              prepare=lambda u, j: delete_unit_snapshots(conn, u, j))


def run_units(units, args, kind, move, capacity_pool, extra_bytes=lambda u: 0, prepare=None):
    os.makedirs(LOG_DIR, exist_ok=True)
    journal_path = os.path.join(LOG_DIR, f"{kind}-{datetime.datetime.now():%Y%m%d-%H%M%S}.jsonl")
    log(f"journal: {journal_path}")
    signal.signal(signal.SIGINT, on_sigint)
    auto = args.yes
    done = failed = skipped_n = 0
    STATUS.update(path=os.path.join(LOG_DIR, "status.txt"), started=time.time(), units_total=len(units),
                  units_done=0, units_failed=0, units_skipped=0, unit_n=0, recent=[],
                  bytes_total=sum(i["used"] for u in units for i in u["images"]), bytes_done=0)
    log(f"live status: {STATUS['path']}  (watch -n2 cat {STATUS['path']})")
    with open(journal_path, "a") as jf:
        for n, u in enumerate(units, 1):
            if _stop_requested:
                break
            unit_bytes = sum(i["used"] for i in u["images"])
            label = u["vm_name"] or f"detached volume {u['id']}"
            write_status(unit_n=n, vm=f"{label} [{u['vm_state'] or '-'}]", unit_bytes=unit_bytes, pct=0,
                         phase="waiting for confirmation" if not auto else "starting", image=None)
            print()
            print(f"[{n}/{len(units)}] {describe(u)}")
            if not auto:
                ans = input("migrate? [y]es / [s]kip / [a]ll remaining / [q]uit: ").strip().lower()
                if ans == "q":
                    break
                if ans == "s":
                    skipped_n += 1
                    STATUS["bytes_total"] -= unit_bytes
                    write_status(units_skipped=skipped_n, unit_bytes=0)
                    continue
                if ans == "a":
                    auto = True
                elif ans != "y":
                    continue

            def journal(event, **kw):
                jf.write(json.dumps({"ts": datetime.datetime.now().isoformat(timespec="seconds"),
                                     "unit": u["id"], "vm": u["vm_name"], "event": event, **kw}) + "\n")
                jf.flush()

            t_unit = time.time()
            try:
                health_ok()
                capacity_ok(capacity_pool(u), unit_bytes + extra_bytes(u))
                process_unit(u, args, journal, move, prepare)
                done += 1
                STATUS["bytes_done"] += unit_bytes
                STATUS["recent"].append(f"{datetime.datetime.now():%H:%M:%S} OK     {label} "
                                        f"({fmt_bytes(unit_bytes)}, {time.time() - t_unit:.0f}s)")
                write_status(units_done=done, unit_bytes=0, pct=0, phase="done")
            except Exception as e:
                failed += 1
                log(f"  FAILED: {e}")
                journal("unit_failed", error=str(e))
                STATUS["bytes_total"] -= unit_bytes
                STATUS["recent"].append(f"{datetime.datetime.now():%H:%M:%S} FAILED {label}: {str(e)[:150]}")
                write_status(units_failed=failed, unit_bytes=0, pct=0, phase="failed")
                if not args.keep_going:
                    log("stopping after failure (use --keep-going to continue past failures)")
                    break
    write_status(phase="finished", vm=None, image=None)
    log(f"finished: {done} migrated, {failed} failed")


# ------------------------------------------------------------------------- Main


def main():
    global LOG_DIR
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db-host")
    ap.add_argument("--db-port")
    ap.add_argument("--db-user")
    ap.add_argument("--log-dir", default=LOG_DIR, help=f"journals and status.txt (default {LOG_DIR})")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inventory", help="classify images and report misplaced / leaked ones")
    p.add_argument("--show", action="append", choices=["misplaced", "leaked", "odd", "all"],
                   help="which image rows to list (repeatable; default: misplaced)")
    p.add_argument("--json", help="also write the full inventory to this file")
    p.add_argument("--no-trace", action="store_true", help="skip the usage_event history lookup")
    p.add_argument("--min-age", type=int, default=60, metavar="MINUTES",
                   help="images created or deleted by CloudStack more recently than this are IN_FLIGHT, "
                        "never leaked (default 60)")
    p.add_argument("--timeline", action="store_true",
                   help="per-week creation/last-access counts for leaked and misplaced images")
    p.set_defaults(func=cmd_inventory)

    p = sub.add_parser("migrate", help="move misplaced volumes onto the data pool, one VM at a time")
    p.add_argument("--vm", action="append", help="only this VM (name or uuid) or volume/image uuid; repeatable")
    p.add_argument("--skip-stopped", action="store_true",
                   help="leave already-stopped VMs out (by default they are migrated and stay stopped)")
    p.add_argument("--include-protected", action="store_true",
                   help="also migrate Kubernetes cluster nodes and PrjAcct* project-account volumes "
                        "(excluded by default)")
    p.add_argument("--order", choices=["used", "name"], default="used", help="smallest first (default) or by name")
    p.add_argument("--limit", type=int, help="process at most N units")
    p.add_argument("--dry-run", action="store_true", help="list what would be done")
    p.add_argument("--yes", action="store_true", help="do not prompt per VM")
    p.add_argument("--keep-going", action="store_true", help="continue with the next VM after a failure")
    p.add_argument("--stop-timeout", type=int, default=900, help="seconds to wait for Stopped")
    p.add_argument("--start-timeout", type=int, default=900, help="seconds to wait for Running")
    p.add_argument("--unwatch-timeout", type=int, default=300,
                   help="seconds to wait for the hypervisor to release the image after stop")
    p.set_defaults(func=cmd_migrate)

    p = sub.add_parser("relocate", help="move volumes into another CloudStack primary pool")
    p.add_argument("--dest-pool", required=True, help="destination CloudStack pool name")
    p.add_argument("--source-pool", action="append",
                   help="only volumes now in this CloudStack pool (repeatable; default: every other pool)")
    p.add_argument("--vm", action="append",
                   help="only this VM (name or uuid) or volume/image uuid; repeatable for developer VMs, "
                        "exactly one for a project/Kubernetes VM")
    p.add_argument("--delete-snapshots", action="store_true",
                   help="for developer VMs only: delete their volume and VM snapshots (via the CloudStack "
                        "API) right before moving them, instead of skipping them. Never applies to "
                        "project/Kubernetes VMs")
    p.add_argument("--list-protected", action="store_true",
                   help="only list the project/Kubernetes VMs that would need relocating, then exit")
    p.add_argument("--live", action="store_true",
                   help="short downtime: stop, link each image to its new pool and repoint the DB row, "
                        "start the VM on the new image, then copy and commit while it runs (librbd "
                        "reads through to the old image until the copy is done). Downtime is a "
                        "stop/start instead of the whole copy")
    p.add_argument("--skip-stopped", action="store_true",
                   help="leave already-stopped VMs out (by default they are relocated and stay stopped)")
    p.add_argument("--order", choices=["used", "name"], default="used", help="smallest first (default) or by name")
    p.add_argument("--limit", type=int, help="process at most N units")
    p.add_argument("--dry-run", action="store_true", help="list what would be done, plus the protected VMs")
    p.add_argument("--yes", action="store_true", help="do not prompt per VM")
    p.add_argument("--keep-going", action="store_true", help="continue with the next VM after a failure")
    p.add_argument("--stop-timeout", type=int, default=900, help="seconds to wait for Stopped")
    p.add_argument("--start-timeout", type=int, default=900, help="seconds to wait for Running")
    p.add_argument("--unwatch-timeout", type=int, default=300,
                   help="seconds to wait for the hypervisor to release the image after stop")
    p.set_defaults(func=cmd_relocate)

    args = ap.parse_args()
    LOG_DIR = args.log_dir
    if os.geteuid() != 0:
        sys.exit("run as root (needs the Ceph admin keyring and root's cmk profile)")
    args.func(args)


if __name__ == "__main__":
    main()
