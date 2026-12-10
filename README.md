# CloudStack role

Author: Brad House<br/>
License: MIT<br/>
Original Repository: https://github.com/bradh352/ansible-role-service-cloudstack

## Overview

This role is designed to deploy CloudStack management and kvm hypervisor nodes.

This role is initially targeting Ubuntu, and tested on 24.04LTS.

This role may also make assumptions that it has been deployed in conjuction
with these additional executed in the below order:
 - [base_linux](https://github.com/bradh352/ansible-role-base-linux)
   - Used for system hardening.
 - [network_vxlanevpn](https://github.com/bradh352/ansible-role-network-vxlanevpn)
   - If VXLAN is to be used, this role is helpful, though not technically
     required.
 - [service_ceph](https://github.com/bradh352/ansible-role-service-ceph)
   - Requires creation of an NFS export associated with a CephFS export.
 - [service_mariadb](https://github.com/bradh352/ansible-role-service-mariadb)
   - If more than one management node, requires setup as a galera cluster.
 - [service_keepalived](https://github.com/bradh352/ansible-role-service-keepalived)
   - If more than one management node, required to create Virtual IPs for
     database access (cloudstack locking doesn't allow any node to be used).
   - It may also be desirable to create a Virtual IP for the cloudstack
     management interface, however, something like HAProxy could also be used
     to balance traffic across nodes
 - [service_certbot](https://github.com/bradh352/ansible-role-service-certbot)
   - Used to provision TLS certificates

## Groups used by this role
- `cloudstack_mgmt`: Members that will have management nodes deployed
- `cloudstack_kvm`: Members that will be brought online as KVM Hypervisors

## Core variables used by this role

***NOTE***: The cloudstack database is always named `cloud` and the usage
database is always `cloud_usage`.  There is no ability to change these.

### Variables used by both Management and Hypervisor nodes

- `cloudstack_version`: Release series to use. E.g. 4.20. Ignored when
  `cloudstack_apt_repo` is set.
- `cloudstack_apt_repo`: Optional. URL of an apt repository of local CloudStack
  builds, e.g. `http://apt.example.com/ubuntu-noble-cloudstack`.
  It **replaces** download.cloudstack.org in
  `/etc/apt/sources.list.d/cloudstack.sources`, so an upstream release is never
  installed over the local build (an upstream `4.22.1.2` sorts above
  `4.22.1.1-local.N`). The repository is unsigned and added as
  `Trusted: yes`. `cloudstack_apt_suite` defaults to the release codename,
  `cloudstack_apt_component` to `main`.
- `cloudstack_package_version`: Optional. Hold every `cloudstack-*` package at
  this exact version, e.g. `4.22.1.1-local.144~noble`, with an apt
  pin (`/etc/apt/preferences.d/cloudstack.pref`, priority 1001). The packages
  are installed with `state: latest`, so without a pin a playbook run installs
  whatever is newest in the repository, on every host. With it, publishing a
  build changes nothing until this variable does. Setting a lower version rolls
  back (the install allows the downgrade). Unset removes the pin.

### Variables used only by KVM hypervisor nodes

- `cloudstack_agent_guest_network_device`: `guest.network.device` in
  `agent.properties`. Default empty, which leaves the value
  `cloudstack-setup-agent` wrote when the host was added. The agent won't start
  if this names neither a bridge nor a device, so set it before removing that
  device.
- `cloudstack_agent_workers`: Size of the agent's request-handler pool
  (`workers` in `agent.properties`). Default 30. The CloudStack package default
  is 5, which is small enough that one blocked libvirt call can consume every
  handler thread and silence the agent completely.
- `libvirt_max_client_requests`: libvirtd's per-client concurrent request window.
  Default 40 (libvirt ships 5). **Must be strictly greater than
  `cloudstack_agent_workers`.** The agent's threads share one connection; if they
  can fill this budget, libvirtd stops reading the connection — including its own
  keepalive ping — and hangs up. Keeping the budget above the thread count makes
  that impossible rather than merely rare.
- `libvirt_max_workers`: libvirtd's server-side worker pool. Default 50 (libvirt
  ships 20). Must stay above `libvirt_max_client_requests` so a single busy client
  cannot consume the whole pool.
- `libvirt_keepalive_interval` / `libvirt_keepalive_count`: keepalive budget for
  libvirtd, in seconds and probes. Default 10 x 18 = 180s (libvirt ships
  5 x 5 = 30s). The agent connects over a local unix socket, so this is not
  detecting network partitions — it only decides how long a busy agent event
  loop may go unanswered before libvirtd closes the connection.

- `cloudstack_rados_osd_op_timeout` / `cloudstack_rados_mon_op_timeout`: bound a
  single Ceph operation, in seconds (`rados.osd.op.timeout` and
  `rados.mon.op.timeout` in `agent.properties`). Both default to 0, which leaves
  the option unset and keeps the librados behaviour of waiting forever. They
  limit ONE operation and not a whole request, so a long running copy or flatten
  is many operations that are each well inside the limit. An operation that never
  completes parks the agent thread that issued it, and since the agent runs a
  host's storage commands in sequence, everything queued behind it stops too.
  60 and 30 are reasonable on a healthy cluster. Requires the agent-side support in
  apache/cloudstack#14199; older agents ignore the keys.

These three must satisfy
`libvirt_max_workers > libvirt_max_client_requests > cloudstack_agent_workers`;
the role asserts it. Raising the agent's workers without raising the budget by
more makes the failure *likelier*, which is the trap the stock 5/5 pair sets.

***Not implemented yet***

- `cloudstack_zone`: Zone to provision host under.
- `cloudstack_pod`: Pod to provision host under.
- `cloudstack_cluster`: Cluster to provision host under.

### Variables used by Management nodes

- `cloudstack_hostname`: Hostname that users will access cloudstack through.
  This will automatically update the `endpoint.url` setting like:
  `https://{cloudstack_hostname}/client/api`.  A DNS `A` record is required to
  point to this name with the Virtual IP assigned to the cloudstack instance.
- `cloudstack_tlscert`: The path to the full TLS certificate including
  intermediates.
  NOTE: Should be the output path from certbot.
- `cloudstack_tlskey`: The path to the TLS private key for the certificate.
- `cloudstack_console_hostname`: Domain suffix for console proxies.  Proxies
  will automatically be created using `NNN-NNN-NNN-NNN.{{ cloudstack_console_hostname }}`.
  Must have a wildcard DNS entry for this suffix.
- `cloudstack_console_tlscert`: The path to the full TLS certificate including
  intermediates for `*.{{ cloudstack_console_hostname }}`.
  NOTE: Should be the output path from certbot.
- `cloudstack_console_tlskey`: The path to the TLS private key for the certificate.
- `cloudstack_ssvm_hostname`: Domain suffix for secondary storage vms.  VMs
  will automatically be created using `NNN-NNN-NNN-NNN.{{ cloudstack_ssvm_hostname }}`.
  Must have a wildcard DNS entry for this suffix.
- `cloudstack_ssvm_tlscert`: The path to the full TLS certificate including
  intermediates for `*.{{ cloudstack_ssvm_hostname }}`.
  NOTE: Should be the output path from certbot.
- `cloudstack_ssvm_tlskey`: The path to the TLS private key for the certificate.
- `cloudstack_public_subnet`: The subnet for the public network.  This is used
  to generate a rule for the allowed proxy ip addresses for ssvm and consoleproxy.
  e.g. `192.168.1.0/24` or `10.10.16.0/20`
- `mariadb_root_password`: Required. Same password as used during deployment of
  mariadb. Currently assumes MariaDB is running on the same node as part of the
  cluster.  Should be stored in the vault.
- `cloudstack_db_user`: Database user to create for 'cloudstack'.
- `cloudstack_db_password`: Required. Password to associate with the cloudstack
  database user.  Should be stored in the vault.
- `cloudstack_mgmt_key`: Required. Encryption key used to store credentials in
  the Cloudstack properties file. This should be a randomly generated text
  string (e.g. same form as a strong password).
- `cloudstack_db_key`: Required. Encryption key used to store credentials in
  the Cloudstack database. This should be a randomly generated text
  string (e.g. same form as a strong password).
- `cloudstack_ceph_fs`: Required. Name of ceph fs to use for secondary storage.
- `cloudstack_mgmt_interface`: Required. Name of the network interface on the
  system to use for communication between hypervisors as well as communication
  with the management nodes.  This is typically not the same interface used
  for public communication to the management nodes or even SSH access to the
  hypervisor nodes, and for this reason can have Jumbo frames enabled.
- `cloudstack_cpu_overprovision`: Multiplier used for allowing CPU
  overprovisioning.  Default 4.
- `cloudstack_disk_overprovision`: Multiplier used for allowing Disk
  overprovisioning.  Default 10.
- `cloudstack_allow_pci_passthrough`: Allow PCI Passthrough. Default `false`.
- `cloudstack_drs_algorithm`: Cluster DRS algorithm (`drs.algorithm`). Default
  `balanced`. Stock CloudStack accepts `balanced` and `condensed`; `weighted`
  balances CPU and memory together rather than only the single metric named by
  `drs.metric`, and requires
  [apache/cloudstack#14111](https://github.com/apache/cloudstack/pull/14111)
  (milestone 24.0).
- `cloudstack_vm_allocation_algorithm`: Host allocator
  (`vm.allocation.algorithm`). Default empty, which leaves the setting alone
  (CloudStack's own default is `random`). Stock 4.22 accepts `random`,
  `firstfit`, `userdispersing`, `userconcentratedpod_random`,
  `userconcentratedpod_firstfit` and `firstfitleastconsumed`;
  `balancedweighted` requires
  [apache/cloudstack#14109](https://github.com/apache/cloudstack/pull/14109)
  (milestone 24.0).

  Setting either to a value the management server does not recognise makes
  `cmk update configuration` fail the play, so leave them at stock unless the
  deployment runs a build carrying those patches.
- `cloudstack_drs_imbalance`: `drs.imbalance`. Default `0.75`. DRS migrates
  when a cluster's imbalance is above 1 minus this, so a higher value migrates
  sooner; `1.0` allows no imbalance. CloudStack's own default is `0.4`.
- `cloudstack_usage_enabled`: Install and run the usage server
  (`cloudstack-usage`), and set `enable.usage.server` to match. Default
  `true`. `false` removes the package from the management servers (without
  purging: its conffiles are links into `/etc/cloudstack/management`). The
  `cloud_usage` database and its grants are created either way: the management
  server's schema upgrades alter its tables, so an upgrade fails without it.
- `cloudstack_extra_config`: Other global settings, as a list of `key`, `val`
  and optional `optional`. Default empty. A setting the management server does
  not have fails the play, so a misspelt name doesn't go unnoticed. With
  `optional: true` it's skipped instead, for a setting that only exists in some
  builds:
  ```yaml
  cloudstack_extra_config:
    - { key: "max.account.cpus", val: "192" }
    - { key: "vm.ha.restart.consider.last.host", val: "false", optional: true }
  ```
  As with the role's own settings, a change restarts the management servers.

The role also sets `indirect.agent.lb.algorithm` to `roundrobin` and
`indirect.agent.lb.check.interval` to `300`, so agents spread over the
management servers in `host` and move back to their preferred one (only when
idle) after it restarts.

#### TLS related variables

- `cloudstack_dns_email`: Used for certbot to specify email to provider.
- `cloudstack_dns_provider`: DNS provider in use for performing the DNS-01
  challenge.  Valid values are currently: `godaddy`, `cloudflare`
- `cloudstack_dns_apikey`: API Key for the DNS provider to be able to create
  a TXT record for `_acme-challenge.{{ cloudstack_hostname }}`.  This API should
  be restricted to exactly that access and nothing more.  Use `Key:Secret` for
  Godaddy keys. For GoDaddy see some information here:
  https://community.letsencrypt.org/t/godaddy-dns-and-certbot-dns-challenge-scripts/210189

#### SAML / IDP related variables
- `cloudstack_saml_enable`: Boolean.  Whether or not to use SAML auth for users.
  Defaults to `false`. Please see the
  [SAML / External IDP](#saml---external-idp) section for more information.
  The remaining `cloudstack_saml_*` configuration values should be set when this
  is enabled.
- `cloudstack_saml_metadata_url`: Required. Metadata URL for SAML
  authentication.
- `cloudstack_saml_user_attribute`: Attribute, which must be configured within
  the SAML provider, which will contain the username used for authentication.
  Cloudstack does not use the SAML NameID for this purpose.  This defaults to
  `uid` if not specified.
- `cloudstack_saml_ldap_server`: Required. Server for LDAP syncing of
  users / groups.
- `cloudstack_saml_use_ssl`: Boolean, whether or not SSL / TLS is required.
  Defaults to `true`.
- `cloudstack_saml_binddn`: Required. Bind DN for requesting users/groups.
- `cloudstack_saml_bindpass`: Required. Bind DN's password for requesting
  users/groups.
- `cloudstack_saml_userdn`: Required. User DN base for LDAP.
- `cloudstack_saml_groupdn`: Required. Group DN base for LDAP.
- `cloudstack_saml_ignore_users`: List of users to NOT import from upstream IDP.
- `cloudstack_saml_ignore_cloudstack_users`: List of users to ignore within
  cloudstack when considering what users exist as well as group membership.
- `cloudstack_saml_ignore_projects`: List of projects in cloudstack to ignore
  (basically don't disable them if they don't exist).
- `cloudstack_saml_delete_disabled_after_days`: Days an account must stay
  disabled before it is deleted, destroying every VM and volume it owns.
  **Defaults to `0`, which never deletes.**  Disabling is what stops a
  departing user's VMs being destroyed; deletion is the irreversible half and
  is opt-in.  See
  [User deactivation and reinstatement](#user-deactivation-and-reinstatement).
- `cloudstack_saml_max_disable_percent`: Refuse to disable more than this
  percentage of enabled accounts in one run, so a truncated directory read is
  not mistaken for a mass departure.  Defaults to `25`, `0` to disable the
  check.
- `cloudstack_saml_max_delete_per_run`: Refuse to delete more than this many
  accounts in one run.  An absolute count rather than a percentage: ordinary
  expiry is one or two accounts at a time, so any percentage low enough to
  catch a bulk expiry also blocks routine deletion.  Defaults to `5`, `0` to
  disable the check.
- `cloudstack_saml_groups_allowed`: Required.  List of groups to use for
  determining if the users within them are to be added to cloudstack.  This also
  allows groups to be matched using fnmatch() patterns, such as `cs_*`.
- `cloudstack_saml_admin_groups`: List of groups in LDAP that will be translated
  to cloudstack administrators. Groups listed here do *not* need to also be
  added to `groups_allowed`. This also allows groups to be matched using
  fnmatch() patterns, such as `cs_*`.
- `cloudstack_saml_project_groups`: List of groups for which a project will be
  created, and the users within will be added to the project.  Groups listed
  here do *not* need to also be added to `groups_allowed`.  This also allows
  groups to be matched using fnmatch() patterns, such as `cs_*`.
- `cloudstack_saml_network_groups`: Dictionary of Network ID to group mappings.
  The network ID is the UUID in Cloudstack, the group is an IdP group that is
  either a single string group name or a list of group name.  Each member of the
  groups specified will be granted access to the given network. This can be used
  for things like L2 Networks. E.g.:
```
"783536ad-c803-40c6-bc10-93d6ba112083":
  - "Software Engineering"
  - "TPS Group"
```
- `cloudstack_saml_attr_username`: LDAP attribute for username, defaults to
  `uid`.
- `cloudstack_saml_attr_fname`: LDAP attribute for first name, defaults to
  `givenName`.
- `cloudstack_saml_attr_lname`: LDAP attribute for last name, defaults to `sn`.
- `cloudstack_saml_attr_email`: LDAP attribute for email, defaults to `mail`.
- `cloudstack_saml_attr_group`: LDAP attribute for group name, defaults to `cn`.
- `cloudstack_saml_attr_group_members`: LDAP attribute containing group members,
  defaults to `uniqueMember`.

### Legacy
- `cloudstack_systemvm`: Path to download systemvm,
  E.g. http://download.cloudstack.org/systemvm/4.20/systemvmtemplate-4.20.0-x86_64-kvm.qcow2.bz2
  Supposedly no longer required as its bundled with the cloudstack-management package.

### Variables for Configuring Cloudstack

***Not implemented yet***

- `cloudstack_zones`: List of Zones to create in Cloudstack.  Most deployments
  will create a single zone per Datacenter.
  - `name`: Required. Name of the zone.  Recommended to keep it short but
    identifiable.  E.g. `us-east-1`
  - `public_dns`: List of IPv4 DNS servers used for resolving DNS names for
    user-created Instances/VMs. At least one server is required, maximum 2.
  - `internal_dns`: List of IPv4 DNS servers used by SystemVMs to resolve names
    of internal services. At least one server is required, maximum 2. May be the
    same as public DNS.  The current deployment scripts are using IP addresses
    and not names.
  - `domain`. Optional. Network domain name for the networks in the zone.
  - `subnet`. Optional. Default subnet with mask for any private networks
    created. They can overlap from network to network. E.g. `10.1.1.0/24`.
  - `networks`: List of physical networks defined in this zone.  Must have at
    least 3 networks, one of each `management`, `public`, and `guest`.
    - `name`: Required. Name of the network.
    - `usage`: Required. Values: `management`, `public`, or `guest`.
    - `isolation`: Required. Values: `VLAN` or `VXLAN`.
    - `subnet`: Required. e.g. `192.168.1.0/24`
    - `bridge`: Required. Name of bridge interface on host to associate with
      this network.
    - `vni`: Optional. If untagged, leave blank.  Otherwise is the VLAN or
      VXLAN vni.
  - `pods`: Required. List of PODs.  PODs are an organizational unit that are
    not directly visible to end users.  Often a pod represents a rack or row
    and typically all hosts in the POD will share the same subnet.  It is
    acceptable to have only one POD in a zone.
    - `name`: Required. Name of POD.
    - `gateway`: Required. Gateway address with subnet on the Management network
      for any System VMs (Console, Secondary Storage, Virtual Router) created.
      ***NOTE:*** It appears this gateway is only used for remote access to the
      SystemVMs and doesn't seem to be used.
    - `start_ip`: Required. Starting IP address for any SystemVMs created in
      this pod. Must be in the same subnet as the gateway.
    - `end_ip`: Required. Ending IP address for any SystemVMs created in
      this pod. Must be in the same subnet as the gateway.
    - `clusters`: Required. List of clusters.  A cluster is a grouping of hosts
      within a POD. The hosts must be identical (CPU, Memory).
      - `name`: Required. Cluster name.

## SAML / External IDP Authentication

SAML Authentication in Cloudstack has 2 parts.  The first part is enabling the
SAML provider, pointing it to the appropriate SAML Metadata endpoint.  On the
IDP side, the Entity ID or SP ID must be set to `org.apache.cloudstack` and a
custom attribute must be specified to advertise the username back to cloudstack.
The attribute name is defined in `user_attribute` above.  The
`cloudstack_hostname` must also be configured to an appropriate value due to
the redirects. However this may be an ip address if needed during testing.

The second part is syncing and associating users in cloudstack with the external
IDP.  The syncing portion assumes that LDAP is available from the IDP for this
purpose.  LDAP authentication is not used because the IDP may require 2FA, and
does not provide enough flexibility for assigning users to projects.


### User deactivation and reinstatement

When a user disappears from LDAP their account is **disabled**, not deleted, and
its project and network memberships are left intact.  If they reappear the
account is re-enabled on the next sync with its original VMs and volumes.  An
account that stays disabled for `cloudstack_saml_delete_disabled_after_days`
is then deleted, destroying everything it owns -- but that is **off by default**
(`0`), so out of the box accounts are disabled and kept indefinitely.

Disable timestamps are still recorded while deletion is off, so the retention
clock reflects when each account actually went away rather than when deletion
was switched on.  The flip side is that enabling it later finds a backlog of
accounts already past the window; `cloudstack_saml_max_delete_per_run` refuses
a bulk expiry rather than acting on it, so that is a deliberate decision at the
time rather than a surprise.

Absence is ambiguous -- deactivated in the IDP, dropped from a group, a renamed
group, or an incomplete directory read all look identical -- so the timing rules
fail towards keeping data:

- The clock starts when the sync disables the account, never retroactively.  An
  account already disabled but unstamped is stamped with the current time, so
  nothing can be deleted until a full window has passed after deployment.
- Reinstating clears the stamp, so a later deactivation gets a fresh window.
- A missing or unparseable stamp is rewritten, never treated as infinitely old.

Cloudstack does not record when an account changed state, so the sync stores the
time in the account's `accountdetails` map under `ldapsync_disabled_since`.  It
lives on the account rather than on disk because each management node runs this
from its own staggered cron entry.

Because LDAP is the source of truth, an account an administrator disabled by hand
is re-enabled on the next sync if that user is still in LDAP.  To hold one
disabled, list them in **both** `cloudstack_saml_ignore_users` (so the sync stops
importing them from the IDP) and `cloudstack_saml_ignore_cloudstack_users` (so it
stops reconciling the existing account).  Listing only the second makes the sync
treat them as a new user and fail trying to re-create the account.

An account left `locked` is never disabled, deleted, stamped or re-enabled by
the sync, so locking is a durable administrative hold.  A stamp left on an
account that is later locked is cleared, so unlocking it back to `disabled`
starts a fresh retention window rather than expiring it immediately.

Rolling back is destructive: the previous script deletes absent accounts outright,
so the first run after a downgrade destroys whatever was being retained.  Set
`cloudstack_saml_delete_disabled_after_days: 0` and let the disabled accounts
drain first.  Note that `ldapsync_disabled_since` is left on the account when the
role is removed.

### Guarding against an incomplete directory read

LDAP servers cap search results -- commonly at 1000 entries -- and report
`sizeLimitExceeded` alongside a *partial* result set rather than an error, so a
truncated directory reads as a mass departure.  Both searches are paged and the
result code is checked; a failed or empty search aborts the run.

As a backstop, the sync aborts before modifying anything if more than
`cloudstack_saml_max_disable_percent` of the enabled accounts are absent in one
run.  Up to 3 accounts may always be disabled regardless, so an ordinary
departure does not trip the guard on a small deployment.  An untrustworthy
directory read poisons the project and network reconciliation as much as the
disable pass, which is why this one stops the whole run.

Deletion has its own ceiling, `cloudstack_saml_max_delete_percent`, measured
against the *disabled* accounts.  It is deliberately separate: accounts can
reach the delete pass without ever having passed the disable guard, because a
pre-existing disabled population -- or accounts an admin disabled by hand -- is
stamped in bulk on the first run and then expires all on the same day.  No
small-count exemption applies to it, since deletion is irreversible.

Exceeding it skips only the delete pass, and refuses the deletions outright
rather than trimming them to a per-run allowance -- an allowance would just
spread the same bulk deletion across consecutive runs, which on an hourly cron
is a few hours rather than a refusal.  The rest of the sync continues, and the
message names the setting to raise if the expiry is genuine.

Deletion re-reads each account immediately before destroying it and skips any
that is no longer disabled, or whose disable timestamp changed since the run
started, so an account another node re-enabled mid-run is not deleted on a
stale snapshot.  A timestamp dated in the future is skipped rather than acted
on, since it means this node's clock disagrees with the one that wrote it.
Deletion arithmetic is only as trustworthy as the clock behind it, so the
management nodes must have working NTP.

## Moving volumes between RBD primary pools

CloudStack can't move an RBD volume between primary pools once storage tags
are in play.  `migrateVolume` refuses when the destination pool's tags don't
match the volume's offering.  Changing a compute offering's tags is refused
while a volume using it sits on a pool without the new tags.  And the planner
reuses a Ready volume's existing pool without re-checking tags, so a disk stays
wherever it was first created.

The role installs `/usr/local/sbin/cloudstack-rbd-migrate` on management nodes
to do the move underneath CloudStack: `rbd migration` copies the image, then
the volume's `pool_id` is repointed (and `last_pool_id` set to the old pool).
It is never run by the role.  Run it as root on a management node that is also
a Ceph admin node.  The DB password comes from `$CS_DB_PASSWORD` or a prompt,
never from the command line.

```
read -rs CS_DB_PASSWORD; export CS_DB_PASSWORD
cloudstack-rbd-migrate inventory
cloudstack-rbd-migrate relocate --dest-pool vm-images-ec62 --source-pool vm-images --dry-run
cloudstack-rbd-migrate relocate --dest-pool vm-images-ec62 --source-pool vm-images --yes --keep-going
cloudstack-rbd-migrate relocate --dest-pool vm-images-ec62 --vm <name|uuid> --live
```

Each run writes a journal and a live `status.txt`
(`watch -n2 cat /var/log/cloudstack-rbd-migrate/status.txt`).

What it will and won't do:

- **One row per UPDATE.**  The only write to the CloudStack DB is
  `UPDATE volumes SET pool_id, last_pool_id`.  Its WHERE clause matches the
  volume's id, uuid, path, pool, attached VM, state and not-removed, all
  re-read just before the move.  It commits only if exactly one row changed.
  `--dry-run` runs the same WHERE as a count for every planned volume and
  refuses if any doesn't match exactly one row.
- **Project and Kubernetes VMs are protected.**  They are listed
  (`--list-protected`) but only moved one per run, named with `--vm`.
  Everything else is treated as a developer VM that may be stopped and moved
  in bulk.
- **Snapshots block a move** unless `--delete-snapshots` is given.  That flag
  deletes the VM and volume snapshots through the CloudStack API first, never
  touches protected VMs, and `--dry-run` lists what it would delete.
- **Template clones are flattened** (when they have no snapshots), so they
  stop depending on a template copy in the old pool.  Then they are
  `rbd sparsify`'d to give back the zero-filled objects flattening creates.
- **Downtime.**  By default the VM is stopped for the whole copy (measured at
  about 1.2 GB/s end to end).  With `--live` it is stopped only long enough to
  link the image and repoint the row (about 15 s plus boot), then started on
  the destination image while `rbd migration execute` copies underneath it.
  Until the copy finishes, librbd reads through to the old image for anything
  not yet copied.
- **Failure handling.**  Any failure before the VM is started on the new image
  aborts the migration and checks that the source is back exactly as it was.
  With `--live`, a failure after the VM has started is never aborted: abort
  would discard what the VM has written.  The VM keeps running and the message
  gives the `rbd migration execute` / `commit` commands to finish by hand.  If
  an abort itself fails, the VM is left stopped and the run says so.

Its tests run without Ceph or a database: `python3 tests/test_cloudstack_rbd_migrate.py`.

## Troubleshooting / Research

Secondary storage requires HTTPS, so you may get a network error unless TLS is configured properly as per https://www.shapeblue.com/securing-cloudstack-4-11-with-https-tls/
A workaround is to accept the certificate by going to https://{{ ssvm ip }} and accept the certificate then try again

