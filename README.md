# Dell PowerScale / Isilon (OneFS) incident response collector

A free, read-only script that collects forensic evidence from a Dell PowerScale (Isilon) OneFS cluster after ransomware or data theft: who has access, what is exported, what changed, and the protocol audit trail of who touched which file.

Built by the [TSV Group](https://tsvgroup.co) incident response team from a real ransomware case on a multi-cluster estate. Not affiliated with or endorsed by Dell Technologies.

| | |
|---|---|
| Script | `onefs_collect_v2.sh` |
| Version | 2.1 |
| SHA-256 | `1a0af699ed84e375e621f1985bcbf8b2a4926f4c834b20fde51158c19677eb66` |
| Runs on | OneFS 8.x and 9.x (tested on 9.7), as root on one node. Collects from all nodes with `isi_for_array`. |

## What it collects (15 phases)

1. Cluster and node identity
2. Live host state, per node
3. Accounts, providers, roles and privileges
4. Persistence: SSH keys, sudo, cron, startup files, SUID files
5. Everything exported: SMB, NFS (in **every** access zone), S3 keys, HDFS, FTP, HTTP
6. Who is connected right now
7. Snapshots and SmartLock / WORM (snapshot deletion is a ransomware tell)
8. SyncIQ replication policies and targets (a rogue target is exfiltration)
9. Audit configuration and CEE consumers
10. Antivirus / ICAP
11. Events, alerts and jobs
12. Network exposure and firewall
13. Certificates and remote support
14. System logs (pattern sweep, including `lsassd.log`)
15. **Protocol and config audit export**, one file per node per day, gzipped

Optional: a scan of the shares for ransom notes, encrypted extensions and files changed in the incident window.

## Safety

- Read-only. No writes to, deletions from, or reconfiguration of the cluster.
- Nothing is uploaded anywhere. Nothing leaves the array.
- Every command is recorded in `_manifest.tsv` with its exit code, run time, size and hash.
- `--dry-run` prints every command and exits, so you can get change approval first.

## How to run

1. Copy the script to an exec-allowed path on **one** node. Not `/ifs`, which is mounted `noexec`:
   ```sh
   scp onefs_collect_v2.sh root@<node>:/var/tmp/
   ```
2. SSH in as root and run, for example:
   ```sh
   sh /var/tmp/onefs_collect_v2.sh /ifs/data/TSV_IR --audit --start 2026-07-18 --end 2026-07-30
   ```
3. Send back the `.tgz` and the `.sha256` next to it.

| Option | Meaning |
|---|---|
| `<output dir>` | Where to write (on `/ifs` is fine; needs a few GB) |
| `--audit` | Export the protocol and config audit for `--start` to `--end` (YYYY-MM-DD) |
| `--scan <paths>` or `--scan auto` | Scan shares for notes, extensions and recent changes. `auto` derives paths from the access zones |
| `--gather` | Also run `isi_gather_info` (do not enable its upload during an incident) |
| `--window N` | If `--start` is not given, the audit starts N days ago (default 25) |
| `--dry-run` | Print the commands, run nothing |

Before using `--scan`, edit `EXT_PATTERNS` and `NOTE_PATTERNS` at the top to match **your** ransomware. An unconfirmed pattern returns "clean" and means nothing.

## Lessons built in

- Exports in non-System access zones are enumerated: on one cluster every NFS export lived outside the System zone and a System-only query returned nothing.
- The audit export runs per node, per day, so one busy day cannot use the whole size budget before the detonation day.
- The script records when auditing was switched on, so a gap reads as "no data", not "no activity".
- Commands whose syntax differs between OneFS versions try several spellings and record which one worked.

## Need help?

If the output shows signs of compromise, or you want a second pair of eyes on it, the [TSV Group](https://tsvgroup.co) incident response team can help: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty. Test it on a non-production system first where you can, and follow your own change process.
