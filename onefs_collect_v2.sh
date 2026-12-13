#!/bin/sh
###############################################################################
#  TSV Group - Dell EMC Isilon / PowerScale (OneFS) forensic collection  v2
#  https://tsvgroup.co  READ-ONLY.  Does not modify the cluster.
#
#  v2 changes, all driven by real runs on production clusters:
#    * every command that returned a usage/syntax error on OneFS 9.7 is fixed,
#      and where the correct spelling varies by version the script now TRIES
#      SEVERAL VARIANTS and records which one worked (try_ helper)
#    * the node default shell is zsh, which aborts on an unmatched glob - all
#      globs are now quoted, so the SSH-key sweep actually runs
#    * `du -sh /ifs/.ifsvar/audit` timed out against a multi-TB audit store; replaced
#      with a bounded listing that cannot hang
#    * /var/log file list replaced with a pattern sweep - five of the hard-coded
#      names do not exist on 9.7, and lsassd.log (the one that matters) was not
#      in the list
#    * PROTOCOL AUDIT EXPORT is now the headline phase and runs PER NODE, gzipped
#    * added antivirus/ICAP, CEE consumer and snapshot-failure collection
#
#  ===========================  HOW TO RUN  ================================
#  1. Copy to an exec-allowed path on ONE node. NOT /ifs - it is mounted noexec.
#         scp onefs_collect_v2.sh root@<node>:/var/tmp/
#  2. SSH in as root and run:
#
#         sh /var/tmp/onefs_collect_v2.sh /ifs/data/TSV_IR --audit --start 2026-07-18 --end 2026-07-30
#
#     Add --scan to also hunt encrypted files / ransom notes on the shares:
#         --scan /ifs/data/cifs/<share>,/ifs/data/nfs/<export>   (or --scan auto)
#
#  3. Send back the .tgz and the .sha256 next to it.
#
#  --dry-run prints every command and exits, touching nothing. Use it to get
#  change-approval before running on production.
#
#  ==========================  WHAT THIS DOES NOT DO  ======================
#  * No writes to, deletions from, or reconfiguration of the cluster.
#  * No upload to Dell or anywhere else. Nothing leaves the array.
#  * Every command executed is recorded in _manifest.tsv with its exit code.
#  =========================================================================
###############################################################################

set +m 2>/dev/null      # suppress job-control noise from the timeout watchdog

# --------------------------------------------------------------- known-bad
# EDIT before enabling --scan. Confirm the extension from a known-encrypted
# host first; an unconfirmed pattern returns clean and means nothing.
EXT_PATTERNS='*.locked *.warlock *.x2anylock *.crypt *.encrypted'
# v2.1: '*READ*ME*.txt' matched hundreds of vendor driver READMEs and not one
# ransom note. Match the actual note name of your ransomware and close variants only.
NOTE_PATTERNS='How?To?Restore?Your?Files.txt *How*to*decrypt*.txt *HOW_TO_*.hta *RESTORE*FILES* *_readme.txt *ransom*.txt'

# ------------------------------------------------------------------ defaults
CMD_TIMEOUT=180               # seconds per command
AUDIT_TIMEOUT=1800            # audit export gets much longer
SCAN_TIMEOUT=10800            # v2.1: 3h - scans timed out at 1800s on large trees
MAXAUDIT=$((1024*1024*1024))  # cap the config-audit export at 1 GB (pre-gzip)
MAXDAY=$((512*1024*1024))     # v2.1: per-node PER-DAY protocol cap, so one busy
                              # day cannot consume the whole window's budget
WINDOW=25
DO_AUDIT=0; DO_GATHER=0; DRYRUN=0; SCAN_PATHS=''; ASTART=''; AEND=''

OUT_BASE=''
while [ $# -gt 0 ]; do
  case "$1" in
    --audit)   DO_AUDIT=1 ;;
    --gather)  DO_GATHER=1 ;;
    --dry-run) DRYRUN=1 ;;
    --scan)    shift; SCAN_PATHS="$1" ;;
    --window)  shift; WINDOW="$1" ;;
    --start)   shift; ASTART="$1" ;;
    --end)     shift; AEND="$1" ;;
    -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
    -*)        echo "ERROR: unknown option $1"; exit 1 ;;
    *)         OUT_BASE="$1" ;;
  esac
  shift
done

if [ -z "$OUT_BASE" ]; then
  echo "ERROR: no output directory given."
  echo "Usage: sh onefs_collect_v2.sh /ifs/data/TSV_IR --audit --start 2026-07-18 --end 2026-07-30"
  exit 1
fi
if [ "`id -u 2>/dev/null`" != "0" ]; then
  echo "WARNING: not running as root - most isi commands will fail. 5s to abort."
  sleep 5
fi

HOST=`hostname 2>/dev/null || echo unknown-node`
STAMP=`date -u +%Y%m%dT%H%M%SZ 2>/dev/null || echo nodate`
CASE="TSV_OneFS_${HOST}_${STAMP}"
OUT="${OUT_BASE}/${CASE}"

if [ "$DRYRUN" = "0" ]; then
  mkdir -p "$OUT" 2>/dev/null
  [ -d "$OUT" ] || { echo "ERROR: cannot create $OUT"; exit 1; }
  FREEK=`df -k "$OUT" 2>/dev/null | awk 'NR==2{print $4}'`
  if [ -n "$FREEK" ] && [ "$FREEK" -lt 5242880 ]; then
    echo "WARNING: under 5 GB free at $OUT (${FREEK} KB). The audit export may truncate."
  fi
fi

LOG="$OUT/_collection_log.txt"
MAN="$OUT/_manifest.tsv"
say() { if [ "$DRYRUN" = "1" ]; then echo "$@"; else echo "$@" | tee -a "$LOG"; fi; }

SHA=''
command -v sha256    >/dev/null 2>&1 && SHA='sha256 -q'
[ -z "$SHA" ] && command -v sha256sum >/dev/null 2>&1 && SHA='sha256sum'
hashof() { [ -z "$SHA" ] && { echo "n/a"; return; }; $SHA "$1" 2>/dev/null | awk '{print $1}'; }

TMO=''; command -v timeout >/dev/null 2>&1 && TMO=timeout
_exec() {   # _exec <seconds> <command-string>
  _lim=$1; _c=$2
  if [ -n "$TMO" ]; then $TMO "$_lim" /bin/sh -c "$_c"; return $?; fi
  /bin/sh -c "$_c" & _p=$!
  ( sleep "$_lim"; kill -TERM $_p >/dev/null 2>&1 ) >/dev/null 2>&1 & _w=$!
  wait $_p 2>/dev/null; _rc=$?
  kill -TERM $_w >/dev/null 2>&1; wait $_w >/dev/null 2>&1
  return $_rc
}

_record() {  # _record <sec> <label> <status> <elapsed> <file> <cmd>
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" \
     "`wc -c < "$5" 2>/dev/null | tr -d ' '`" "`hashof "$5"`" "$6" >> "$MAN"
}

# run <section> <label> <command-string>   - never aborts
run() {
  _sec="$1"; _lbl="$2"; _cmd="$3"; _lim="${4:-$CMD_TIMEOUT}"
  if [ "$DRYRUN" = "1" ]; then printf '  [%s] %-26s %s\n' "$_sec" "$_lbl" "$_cmd"; return 0; fi
  mkdir -p "$OUT/$_sec" 2>/dev/null
  _f="$OUT/$_sec/$_lbl.txt"
  { echo "### COMMAND : $_cmd"; echo "### NODE    : $HOST"
    echo "### UTC     : `date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null`"
    echo "### ------------------------------------------------------------"; } > "$_f"
  _t0=`date +%s 2>/dev/null || echo 0`
  _exec "$_lim" "$_cmd" >> "$_f" 2>&1; _rc=$?
  _t1=`date +%s 2>/dev/null || echo 0`
  case "$_rc" in 0) _st=OK ;; 127) _st=NOT_AVAILABLE ;; 124) _st=TIMEOUT ;; *) _st=RC$_rc ;; esac
  _record "$_sec" "$_lbl" "$_st" "$((_t1-_t0))" "$_f" "$_cmd"
  return 0
}

# try_ <section> <label> <cmd1> [cmd2] ...
# OneFS subcommand spelling drifts between releases. Rather than guess, attempt
# each variant in turn and keep the first that exits 0 - recording which. If all
# fail, every attempt's output is kept so the failure is still evidence.
try_() {
  _sec="$1"; _lbl="$2"; shift 2
  if [ "$DRYRUN" = "1" ]; then
    for c in "$@"; do printf '  [%s] %-26s TRY %s\n' "$_sec" "$_lbl" "$c"; done
    return 0
  fi
  mkdir -p "$OUT/$_sec" 2>/dev/null
  _f="$OUT/$_sec/$_lbl.txt"
  { echo "### NODE    : $HOST"
    echo "### UTC     : `date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null`"
    echo "### variants attempted in order until one succeeds"
    echo "### ------------------------------------------------------------"; } > "$_f"
  _t0=`date +%s 2>/dev/null || echo 0`
  _ok=0; _used=''
  for _c in "$@"; do
    echo "### TRY: $_c" >> "$_f"
    if _exec "$CMD_TIMEOUT" "$_c" >> "$_f" 2>&1; then
      echo "### ^^ SUCCEEDED" >> "$_f"; _ok=1; _used="$_c"; break
    fi
    echo "### ^^ failed, next variant" >> "$_f"
  done
  _t1=`date +%s 2>/dev/null || echo 0`
  [ "$_ok" = "1" ] && _st=OK || _st=ALL_VARIANTS_FAILED
  _record "$_sec" "$_lbl" "$_st" "$((_t1-_t0))" "$_f" "${_used:-$1}"
  [ "$_ok" = "0" ] && say "      - $_lbl: no variant worked on this OneFS build"
  return 0
}

grab() {
  _sec="$1"; _src="$2"
  if [ "$DRYRUN" = "1" ]; then printf '  [%s] COPY %s\n' "$_sec" "$_src"; return 0; fi
  mkdir -p "$OUT/$_sec" 2>/dev/null
  if [ -r "$_src" ]; then
    cp -p "$_src" "$OUT/$_sec/" 2>/dev/null &&
      printf '%s\tCOPY\tOK\t0\t%s\t%s\t%s\n' "$_sec" \
        "`wc -c < "$_src" 2>/dev/null | tr -d ' '`" "`hashof "$_src"`" "$_src" >> "$MAN"
  else
    printf '%s\tCOPY\tMISSING\t0\t0\tn/a\t%s\n' "$_sec" "$_src" >> "$MAN"
  fi
}

[ "$DRYRUN" = "0" ] && printf 'section\tlabel\tstatus\tseconds\tbytes\tsha256\tcommand\n' > "$MAN"

# resolve the audit window
[ -z "$ASTART" ] && ASTART=`date -u -v-${WINDOW}d '+%Y-%m-%d' 2>/dev/null || date -u '+%Y-%m-%d'`
[ -z "$AEND" ]   && AEND=`date -u '+%Y-%m-%d' 2>/dev/null`

say "==============================================================="
say " TSV Group - OneFS / Isilon collection v2      (READ-ONLY)"
say " node      : $HOST"
say " started   : `date -u 2>/dev/null` (UTC)"
say " output    : $OUT"
say " audit     : $DO_AUDIT  ($ASTART .. $AEND)    gather: $DO_GATHER"
say " scan      : ${SCAN_PATHS:-<disabled>}"
say "==============================================================="
[ "$DRYRUN" = "1" ] && say "" && say "*** DRY RUN - nothing executed or written ***" && say ""

# ============================================================ 01 identity
say ""; say "[01/15] Cluster and node identity"
run  01_identity version          'isi version'
run  01_identity uname            'uname -a'
run  01_identity status           'isi status -q'
run  01_identity cluster_identity 'isi cluster identity view'
try_ 01_identity nodes            'isi devices node list' 'isi status -n' 'isi_nodes "%{name} %{id}"'
try_ 01_identity license          'isi license list' 'isi license licenses list' 'isi license view'
try_ 01_identity timezone         'isi timezone settings view' 'isi timezone view'
run  01_identity hw_status        'isi_hw_status'
run  01_identity devices          'isi devices list'
run  01_identity hostnames        "isi_for_array -s 'hostname'"
run  01_identity uptime_all       "isi_for_array -s 'uptime'"
run  01_identity date_all         "isi_for_array -s 'date'"
run  01_identity ntp              'isi ntp servers list'

# ============================================================ 02 host state
say "[02/15] Live host state (per node)"
run 02_hoststate processes      "isi_for_array -s 'ps -auxww'"
run 02_hoststate listeners      "isi_for_array -s 'sockstat -46l'"
run 02_hoststate connections    "isi_for_array -s 'netstat -an'"
run 02_hoststate routes         "isi_for_array -s 'netstat -rn'"
run 02_hoststate kernel_modules "isi_for_array -s 'kldstat'"
run 02_hoststate mounts         'mount'
run 02_hoststate diskfree       'df -h'
run 02_hoststate loggedin       "isi_for_array -s 'w'"
run 02_hoststate last           "isi_for_array -s 'last -n 300'"
run 02_hoststate services       'isi services -a'

# ============================================================ 03 accounts
say "[03/15] Accounts, providers and privilege"
run  03_accounts users_all        'isi auth users list --zone System'
run  03_accounts users_local      'isi auth users list --provider local --zone System'
run  03_accounts users_detail     'isi auth users list --provider local --zone System --verbose'
run  03_accounts groups           'isi auth groups list --zone System'
run  03_accounts roles            'isi auth roles list --zone System'
# v2: filter separators and the "Total:" footer, else the loop ends non-zero
run  03_accounts roles_detail \
  "isi auth roles list --zone System 2>/dev/null | awk 'NR>2 && \$1 !~ /^-/ && \$1 !~ /^Total/ {print \$1}' | while read r; do [ -n \"\$r\" ] && echo \"=== ROLE: \$r\" && isi auth roles view \"\$r\" --zone System 2>&1; done; true"
run  03_accounts privileges       'isi auth privileges --verbose'
run  03_accounts providers_status 'isi auth status'
run  03_accounts ads              'isi auth ads list --verbose'
run  03_accounts ldap             'isi auth ldap list --verbose'
run  03_accounts local_providers  'isi auth local list --verbose'
run  03_accounts file_providers   'isi auth file list --verbose'
try_ 03_accounts mapping          'isi auth mapping list --zone System' 'isi auth mapping dump --zone System' 'isi auth mapping view --zone System'
run  03_accounts zones            'isi zone zones list --verbose'
run  03_accounts global_settings  'isi auth settings global view'
grab 03_accounts /etc/passwd
grab 03_accounts /etc/group

# ============================================================ 04 persistence
say "[04/15] Persistence surfaces (SSH keys, sudo, cron, startup)"
run 04_persistence ssh_settings 'isi ssh settings view'
# v2: node shell is zsh and aborts on an unmatched glob - quote the pattern
run 04_persistence authkeys \
  "isi_for_array -s 'find /root /home /ifs/home -maxdepth 3 -name \"authorized_keys*\" -type f -exec ls -la {} \\; -exec cat {} \\; 2>/dev/null; true'"
run 04_persistence ssh_hostkeys "isi_for_array -s 'ls -la /etc/ssh/ 2>/dev/null; true'"
run 04_persistence sshd_config  "isi_for_array -s 'cat /etc/ssh/sshd_config 2>/dev/null; true'"
run 04_persistence sudoers      "isi_for_array -s 'cat /usr/local/etc/sudoers 2>/dev/null; cat /etc/sudoers 2>/dev/null; true'"
run 04_persistence crontab_root "isi_for_array -s 'crontab -l -u root 2>&1; true'"
run 04_persistence cron_files   "isi_for_array -s 'cat /etc/crontab 2>/dev/null; ls -la /var/cron/tabs/ 2>/dev/null; ls -la /etc/cron.d/ 2>/dev/null; true'"
run 04_persistence rc_conf      "isi_for_array -s 'cat /etc/rc.conf 2>/dev/null; cat /etc/rc.local 2>/dev/null; true'"
run 04_persistence mcp_override 'ls -laR /etc/mcp/override/ 2>/dev/null; true'
run 04_persistence recent_vartmp "isi_for_array -s 'ls -lat /var/tmp/ 2>/dev/null | head -60; true'"
run 04_persistence setuid       "isi_for_array -s 'find /var/tmp /tmp /ifs/home -maxdepth 3 -type f \\( -perm -4000 -o -perm -2000 \\) 2>/dev/null | head -200; true'"

# ============================================================ 05 protocols
say "[05/15] Exported surface - SMB / NFS / S3 / HDFS / FTP / HTTP"
run  05_protocols smb_shares     'isi smb shares list --verbose --zone System'
run  05_protocols smb_shares_all \
  "isi zone zones list 2>/dev/null | awk 'NR>2 && \$1 !~ /^-/ && \$1 !~ /^Total/ {print \$1}' | while read z; do [ -n \"\$z\" ] && echo \"=== ZONE: \$z\" && isi smb shares list --verbose --zone \"\$z\" 2>&1; done; true"
run  05_protocols smb_global     'isi smb settings global view'
run  05_protocols smb_defaults   'isi smb settings shares view --zone System'
run  05_protocols nfs_exports    'isi nfs exports list --verbose --zone System'
# v2.1: on one cluster every NFS export lived in a non-System zone, so the query
# above returned nothing while over 100 TB was being served from another zone.
# Enumerate every zone, always.
run  05_protocols nfs_exports_all \
  "isi zone zones list 2>/dev/null | awk 'NR>2 && \$1 !~ /^-/ && \$1 !~ /^Total/ {print \$1}' | while read z; do [ -n \"\$z\" ] && echo \"=== ZONE: \$z\" && isi nfs exports list --verbose --zone \"\$z\" 2>&1; done; true"
run  05_protocols zone_paths     "isi zone zones list --verbose 2>/dev/null | grep -E '^ *(Name|Path|Zone ID):'; true"
run  05_protocols nfs_global     'isi nfs settings global view'
run  05_protocols nfs_defaults   'isi nfs settings export view --zone System'
run  05_protocols nfs_aliases    'isi nfs aliases list --zone System'
run  05_protocols s3_buckets     'isi s3 buckets list --verbose'
try_ 05_protocols s3_keys        'isi s3 keys view --zone System' 'isi s3 keys list --zone System' 'isi s3 settings zone view --zone System'
run  05_protocols s3_settings    'isi s3 settings global view'
run  05_protocols hdfs           'isi hdfs settings view --zone System'
run  05_protocols ftp            'isi ftp settings view'
run  05_protocols http           'isi http settings view'

# ============================================================ 06 sessions
say "[06/15] Who is connected right now"
run  06_sessions smb_sessions  'isi smb sessions list --verbose'
run  06_sessions smb_openfiles 'isi smb openfiles list'
try_ 06_sessions nfs_locks     'isi nfs locks list' 'isi nfs nlm locks list' 'isi nfs nlm locks view'
try_ 06_sessions nfs_sessions  'isi nfs nlm sessions list' 'isi nfs sessions list'
try_ 06_sessions nfs_waiters   'isi nfs nlm locks waiters list' 'isi nfs locks waiters' 'isi nfs nlm locks waiters'

# ============================================================ 07 snapshots
say "[07/15] Snapshots and WORM  (deletion here is a ransomware tell)"
run  07_snapshots snapshots     'isi snapshot snapshots list --verbose'
run  07_snapshots schedules     'isi snapshot schedules list --verbose'
run  07_snapshots settings      'isi snapshot settings view'
run  07_snapshots aliases       'isi snapshot aliases list'
try_ 07_snapshots usage         'isi snapshot usage view' 'isi snapshot usage list'
run  07_snapshots writable      'isi snapshot writable list'
run  07_snapshots worm_domains  'isi worm domains list --verbose'
try_ 07_snapshots smartlock     'isi worm domains list' 'isi smartlock domains list'
run  07_snapshots quotas        'isi quota quotas list --verbose'
# v2: snapshot creation was failing ~29,000 times - capture why
run  07_snapshots snap_failures "isi event groups list 2>/dev/null | grep -i SNAP_CREATE_FAILED; true"

# ============================================================ 08 replication
say "[08/15] Replication / SyncIQ  (a rogue target here IS exfiltration)"
run  08_replication sync_policies 'isi sync policies list --verbose'
run  08_replication sync_detail \
  "isi sync policies list 2>/dev/null | awk 'NR>2 && \$1 !~ /^-/ && \$1 !~ /^Total/ {print \$1}' | while read p; do [ -n \"\$p\" ] && echo \"=== POLICY: \$p\" && isi sync policies view \"\$p\" 2>&1; done; true"
run  08_replication sync_jobs     'isi sync jobs list --verbose'
run  08_replication sync_reports  'isi sync reports list'
try_ 08_replication sync_target   'isi sync target reports list' 'isi sync target policies list --verbose' 'isi sync target policy list'
run  08_replication sync_settings 'isi sync settings view'
run  08_replication cloudpools    'isi cloud pools list --verbose'
run  08_replication cloud_accounts 'isi cloud accounts list --verbose'

# ============================================================ 09 audit config
say "[09/15] Audit configuration and CEE consumers"
run 09_audit settings   'isi audit settings view'
run 09_audit global     'isi audit settings global view'
run 09_audit topics     'isi audit topics list'
run 09_audit progress   'isi audit progress view'
run 09_audit viewer_help 'isi_audit_viewer -h 2>&1; true'
# v2: du -sh against a multi-TB store timed out. Bounded listing only.
run 09_audit store_listing 'ls -la /ifs/.ifsvar/audit/ /ifs/.ifsvar/audit/logs/ 2>/dev/null; true'

# ============================================================ 10 antivirus
say "[10/15] Antivirus / ICAP  (an unreachable ICAP server is itself a finding)"
try_ 10_antivirus av_servers  'isi antivirus servers list' 'isi avscan servers list'
try_ 10_antivirus av_policies 'isi antivirus policies list' 'isi avscan policies list'
try_ 10_antivirus av_settings 'isi antivirus settings view' 'isi avscan settings view'
try_ 10_antivirus av_reports  'isi antivirus reports scans list' 'isi avscan reports list'

# ============================================================ 11 events
say "[11/15] Events, alerts and jobs"
# v2: --limit is not a valid option on 9.7
run 11_events groups      'isi event groups list'
run 11_events events      'isi event events list'
run 11_events alerts      'isi event alerts list'
run 11_events channels    'isi event channels list --verbose'
run 11_events job_list    'isi job jobs list --verbose'
run 11_events job_events  'isi job events list'
run 11_events job_reports 'isi job reports list'
run 11_events job_policies 'isi job policies list'

# ============================================================ 12 network
say "[12/15] Network exposure and firewall"
run 12_network interfaces  'isi network interfaces list --verbose'
run 12_network pools       'isi network pools list --verbose'
run 12_network rules       'isi network rules list --verbose'
run 12_network groupnets   'isi network groupnets list --verbose'
run 12_network subnets     'isi network subnets list --verbose'
run 12_network dnscache    'isi network dnscache view'
run 12_network fw_settings 'isi network firewall settings view'
run 12_network fw_policies 'isi network firewall policies list --verbose'
run 12_network fw_rules \
  "isi network firewall policies list 2>/dev/null | awk 'NR>2 && \$1 !~ /^-/ && \$1 !~ /^Total/ {print \$1}' | while read p; do [ -n \"\$p\" ] && echo \"=== POLICY: \$p\" && isi network firewall policies view \"\$p\" 2>&1; done; true"

# ============================================================ 13 trust
say "[13/15] Certificates and remote support"
run  13_trust cert_server    'isi certificate server list --verbose'
run  13_trust cert_authority 'isi certificate authority list --verbose'
run  13_trust esrs           'isi esrs view'
try_ 13_trust supportassist  'isi supportassist settings view' 'isi supportassist view'
run  13_trust snmp           'isi snmp settings view'
run  13_trust upgrade        'isi upgrade view; isi upgrade patches list'

# ============================================================ 14 logs
say "[14/15] System logs"
# v2: sweep by pattern. Five hard-coded names in v1 do not exist on 9.7, and
# lsassd.log - the authentication log, the one that mattered - was not listed.
run 14_logs log_inventory     'ls -la /var/log/ 2>/dev/null; true'
run 14_logs log_inventory_all "isi_for_array -s 'ls -la /var/log/ | head -100; true'"
if [ "$DRYRUN" = "0" ]; then
  mkdir -p "$OUT/14_logs" 2>/dev/null
  for f in /var/log/messages /var/log/messages.0 /var/log/auth.log /var/log/*.log; do
    [ -f "$f" ] || continue
    sz=`wc -c < "$f" 2>/dev/null | tr -d ' '`
    [ -z "$sz" ] && continue
    if [ "$sz" -gt 314572800 ]; then          # >300 MB: keep the tail only
      tail -c 314572800 "$f" > "$OUT/14_logs/`basename "$f"`.tail" 2>/dev/null
      printf '14_logs\tTAIL\tOK\t0\t314572800\tn/a\t%s (truncated from %s bytes)\n' "$f" "$sz" >> "$MAN"
    else
      grab 14_logs "$f"
    fi
  done
else
  echo "  [14_logs] COPY /var/log/*.log  (size-capped, tail beyond 300 MB)"
fi

# ============================================================ 15 audit export
if [ "$DO_AUDIT" = "1" ]; then
  say "[15/15] PROTOCOL + CONFIG AUDIT EXPORT   $ASTART .. $AEND"
  say "      This is the record of who touched which file. It is the point of the run."
  if [ "$DRYRUN" = "1" ]; then
    echo "  [15_auditlog] isi_audit_viewer -t config -s '$ASTART 00:00:00' -e '$AEND 23:59:59'"
    echo "  [15_auditlog] isi_audit_viewer -t protocol -n <each LNN> -s ... -e ...  (gzipped)"
  else
    mkdir -p "$OUT/15_auditlog" 2>/dev/null
    # config audit: small, take it whole
    run 15_auditlog config_audit \
      "isi_audit_viewer -t config -s '$ASTART 00:00:00' -e '$AEND 23:59:59' 2>&1 | head -c $MAXAUDIT" "$AUDIT_TIMEOUT"
    # Record when auditing was actually switched on. On one cluster it was enabled
    # mid-window, so days of the requested window never existed - without
    # this line an empty export looks like "no activity" rather than "no data".
    run 15_auditlog audit_enabled_when \
      "isi_audit_viewer -t config 2>/dev/null | grep -m5 -i 'audit' | head -5; true" 300

    LNNS=`isi status -q 2>/dev/null | awk '$1 ~ /^[0-9]+$/ {print $1}' | sort -nu`
    [ -z "$LNNS" ] && LNNS=`isi_for_array -s 'echo x' 2>/dev/null | sed -n 's/^[^-]*-\([0-9][0-9]*\):.*/\1/p' | sort -nu`
    [ -z "$LNNS" ] && LNNS=1
    say "      nodes to export: `echo $LNNS | tr '\n' ' '`"
    # v2.1: export ONE FILE PER DAY per node. A single window-wide export with a
    # byte cap fills up on the first busy day - one run burned its whole 1 GB
    # on the first day and never reached the detonation day. Per-day files mean every
    # day in the window gets its own budget and the detonation day always lands.
    # Build the day list once. `test` has no portable string < operator, so the
    # window is walked with date(1) arithmetic and a hard bound instead.
    DAYS=''; _d="$ASTART"; _guard=0
    while [ "$_guard" -lt 400 ]; do
      DAYS="$DAYS $_d"
      [ "$_d" = "$AEND" ] && break
      _nd=`date -u -j -v+1d -f "%Y-%m-%d" "$_d" "+%Y-%m-%d" 2>/dev/null`
      [ -z "$_nd" ] && _nd=`date -u -d "$_d +1 day" "+%Y-%m-%d" 2>/dev/null`
      [ -z "$_nd" ] && break
      _d="$_nd"; _guard=$((_guard+1))
    done
    say "      days in window:`echo $DAYS | sed 's/ / /g'`"

    for n in $LNNS; do
      say "      ... node $n"
      for _d in $DAYS; do
        _t0=`date +%s 2>/dev/null || echo 0`
        _exec "$AUDIT_TIMEOUT" \
          "isi_audit_viewer -t protocol -n $n -s '$_d 00:00:00' -e '$_d 23:59:59' 2>/dev/null | head -c $MAXDAY | gzip -c" \
          > "$OUT/15_auditlog/protocol_node${n}_${_d}.txt.gz" 2>/dev/null
        _rc=$?; _t1=`date +%s 2>/dev/null || echo 0`
        [ "$_rc" = "0" ] && _st=OK || _st=RC$_rc
        _record 15_auditlog "protocol_node${n}_${_d}" "$_st" "$((_t1-_t0))" \
                "$OUT/15_auditlog/protocol_node${n}_${_d}.txt.gz" \
                "isi_audit_viewer -t protocol -n $n -s $_d -e $_d"
      done
    done
  fi
else
  say "[15/15] AUDIT EXPORT SKIPPED"
  say "      Re-run with:  --audit --start $ASTART --end $AEND"
  say "      Without it this collection cannot show who accessed which file."
fi

# ======================================================= optional: file scan
# v2.1: hardcoded scan paths were wrong on one cluster - its data lived under
# a custom /ifs path, not /ifs/data - so the scan searched an empty tree and
# returned a meaningless "clean". Derive the paths from the access zones unless
# the operator supplied them explicitly.
if [ "$SCAN_PATHS" = "auto" ]; then
  SCAN_PATHS=`isi zone zones list --verbose 2>/dev/null \
    | awk '/^ *Path:/{print $2}' | grep -v '^/ifs$' | sort -u | paste -sd, -`
  say "[+] scan paths auto-derived from access zones: ${SCAN_PATHS:-<none found>}"
fi

if [ -n "$SCAN_PATHS" ]; then
  say ""; say "[+] Ransomware artefact scan  - IO INTENSIVE"
  OLDIFS=$IFS; IFS=','
  for p in $SCAN_PATHS; do
    IFS=$OLDIFS
    if [ "$DRYRUN" = "0" ] && [ ! -d "$p" ]; then say "      skip (not a directory): $p"; IFS=','; continue; fi
    tag=`echo "$p" | tr '/' '_' | sed 's/^_//'`
    say "      scanning: $p"
    _ex=''; for e in $EXT_PATTERNS;  do _ex="$_ex -name '$e' -o"; done; _ex=`echo "$_ex" | sed 's/ -o$//'`
    _nt=''; for n in $NOTE_PATTERNS; do _nt="$_nt -name '$n' -o"; done; _nt=`echo "$_nt" | sed 's/ -o$//'`
    # v2.1: all six scans hit the 1800s limit on one cluster - these trees are
    # millions of files. The recent-modified scan proved the more useful of the
    # three anyway, so it runs FIRST and gets the longest budget.
    run 16_scan "recent_${tag}" "find '$p' -xdev -type f -newermt '$ASTART' ! -newermt '$AEND' -print 2>/dev/null | head -50000; true" "$SCAN_TIMEOUT"
    run 16_scan "note_${tag}"   "find '$p' -xdev -type f \\( $_nt \\) -print 2>/dev/null | head -5000; true"   "$SCAN_TIMEOUT"
    run 16_scan "ext_${tag}"    "find '$p' -xdev -type f \\( $_ex \\) -print 2>/dev/null | head -5000; true"    "$SCAN_TIMEOUT"
    IFS=','
  done
  IFS=$OLDIFS
fi

# ==================================================== optional: Dell gather
if [ "$DO_GATHER" = "1" ]; then
  say ""; say "[+] Dell isi_gather_info bundle"
  if [ "$DRYRUN" = "1" ]; then
    say "      would verify an upload-suppression flag exists, then run it"
  elif isi_gather_info --help 2>&1 | grep -q -- '--noupload'; then
    run 17_gather gather 'isi_gather_info --noupload --local-only' 3600
  elif isi_gather_info --help 2>&1 | grep -q -- '--no-upload'; then
    run 17_gather gather 'isi_gather_info --no-upload --local-only' 3600
  else
    say "      SKIPPED - no upload-suppression flag confirmed on this build."
    say "      Do NOT run it with upload enabled during an incident."
    run 17_gather gather_help 'isi_gather_info --help 2>&1; true'
  fi
fi

# ================================================================= package
if [ "$DRYRUN" = "1" ]; then echo ""; echo "*** DRY RUN complete ***"; exit 0; fi

say ""; say "[*] Packaging"
{ echo "TSV Group - OneFS collection manifest (v2)"
  echo "node            : $HOST"
  echo "case            : $CASE"
  echo "collected (UTC) : `date -u 2>/dev/null`"
  echo "onefs version   : `isi version 2>/dev/null | head -1`"
  echo "operator        : `whoami 2>/dev/null`"
  echo "audit phase     : $DO_AUDIT  window $ASTART .. $AEND"
  echo "scan paths      : ${SCAN_PATHS:-none}"
  echo ""
  echo "Commands attempted : `expr \`wc -l < "$MAN"\` - 1`"
  echo "  OK               : `grep -c '	OK	' "$MAN" 2>/dev/null`"
  echo "  all variants fail: `grep -c 'ALL_VARIANTS_FAILED' "$MAN" 2>/dev/null`"
  echo "  timed out        : `grep -c '	TIMEOUT	' "$MAN" 2>/dev/null`"
  echo ""
  echo "READ-ONLY: no cluster configuration was modified. _manifest.tsv lists"
  echo "every command executed with its exit status and output hash."
} > "$OUT/_collection_summary.txt"

cd "$OUT_BASE" 2>/dev/null || cd /
TGZ="${CASE}.tgz"
tar czf "$TGZ" "$CASE" 2>/dev/null
if [ -f "$TGZ" ]; then
  hashof "$TGZ" > "${TGZ}.sha256" 2>/dev/null
  say ""
  say "==============================================================="
  say " DONE"
  say "   bundle : ${OUT_BASE}/${TGZ}"
  say "   sha256 : `cat "${TGZ}.sha256" 2>/dev/null`"
  say "   size   : `du -h "$TGZ" 2>/dev/null | awk '{print $1}'`"
  say ""
  say " Send BOTH the .tgz and the .sha256 to your IR team."
  say " Nothing was uploaded anywhere by this script."
  say "==============================================================="
else
  say "WARNING: tar failed. Send the directory $OUT instead."
fi
