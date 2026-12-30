mkdir -p /etc/systemd/system/node_exporter.service.d /var/lib/node_exporter/textfile_collector /var/lib/node_exporter/state
chmod 700 /var/lib/node_exporter/state
cp -a /etc/systemd/system/node_exporter.service.d/restart.conf /var/lib/node_exporter/state/restart.conf.prev 2>/dev/null

cat <<'EOF' > /etc/systemd/system/node_exporter.service.d/restart.conf
[Unit]
StartLimitIntervalSec=0

[Service]
Restart=always
RestartSec=5
ExecStart=
ExecStart=/usr/local/bin/node_exporter --web.listen-address=:9100 --collector.systemd --collector.systemd.unit-include=(exim|dovecot|lsws|lshttpd|httpd|mysqld|mariadb|mysql|cpanel|cphulkd|cpdavd|cpanel_php_fpm|tailwatchd|queueprocd|dnsadmin|named|pdns|pure-ftpd|proftpd|crond|sshd|lfd|imunify360|imunify360-webshield|lvestats|ea-php[0-9]+-php-fpm|node_exporter|chronyd|rsyslog)[.]service --collector.processes --collector.textfile.directory=/var/lib/node_exporter/textfile_collector
EOF

systemctl daemon-reload
systemctl restart node_exporter
sleep 3
if ! systemctl is-active --quiet node_exporter; then echo "node_exporter FAILED with new flags, rolling back"; cp -a /var/lib/node_exporter/state/restart.conf.prev /etc/systemd/system/node_exporter.service.d/restart.conf; systemctl daemon-reload; systemctl restart node_exporter; fi
rm -f /var/lib/node_exporter/state/restart.conf.prev

cat <<'PYEOF' > /usr/local/sbin/cpanel_prom_metrics.py
import calendar
import fcntl
import glob
import hashlib
import http.client
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

OUT_DIR = "/var/lib/node_exporter/textfile_collector"
STATE_DIR = "/var/lib/node_exporter/state"

SMTP_STATE_KEEP = 2000
SMTP_IP_WINDOW = 86400
SMTP_IP_CAP = 2000
DEFER_ID_KEEP = 7 * 86400
DEFER_ID_CAP = 20000
HOST_IP_RE = re.compile(r" H=(?:\S+ )?(?:\(.*?\) )?\[([0-9A-Fa-f:.]+)\]")

SYSMAIL_CACHE = os.path.join(STATE_DIR, "sysmail_cache.json")
SYSMAIL_INTERVAL = 3600
SYSMAIL_BUDGET = 120
SYSMAIL_CAP = 2000000
CPANEL_USERS_DIR = "/var/cpanel/users"
MAILBOX_FILE_CAP = 16 * 1024 * 1024

IMUNIFY_RESOLVED = {
    "cleanup_done",
    "cleanup_removed",
    "restored_from_backup",
}

LFD_BLOCK_RE = re.compile(r"\*Blocked in csf\*(?:\s+for\s+(\d+)\s+secs)?\s*\[([A-Za-z0-9_]+)\]", re.IGNORECASE)
LFD_LOGIN_WORDS = ("login", "authentication", "ssh", "imap", "pop3", "smtp", "cpanel", "webmail", "ftp")

RBL_CACHE = os.path.join(STATE_DIR, "rbl_cache.json")
RBL_INTERVAL = 1800
RBL_TIMEOUT = 2.5
RBL_WORKERS = 8
RBL_RESOLVERS_FILE = "/etc/cpanel_rbl_resolvers"
RBL_SPAMHAUS_KEY_FILE = "/etc/cpanel_rbl_spamhaus_key"
RBL_LISTS = (
    ("Spamhaus ZEN", "zen.spamhaus.org", None),
    ("SpamCop", "bl.spamcop.net", None),
    ("Barracuda", "b.barracudacentral.org", None),
    ("UCEPROTECT L1", "dnsbl-1.uceprotect.net", None),
    ("PSBL", "psbl.surriel.com", None),
    ("Mailspike", "bl.mailspike.net", (2, 10, 11, 12, 13, 14)),
)

UNIT_MULT = {
    "": 1.0,
    "K": 1024.0,
    "M": 1024.0 ** 2,
    "G": 1024.0 ** 3,
    "T": 1024.0 ** 4,
    "P": 1024.0 ** 5,
    "E": 1024.0 ** 6,
}

def esc(val):
    return str(val).replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')

def fmt_labels(labels):
    if not labels:
        return ""
    inner = ",".join(f'{k}="{esc(v)}"' for k, v in labels.items())
    return "{" + inner + "}"

def add_metric(lines, name, value, labels=None):
    lines.append(f"{name}{fmt_labels(labels)} {value}")

def add_header(lines, name, mtype, help_text):
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} {mtype}")

def write_prom(path, lines):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)

def run_cmd(cmd, timeout=15):
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"{cmd[0]} rc={res.returncode}: {res.stderr.strip()[:200]}")
    return res.stdout

def parse_num(val):
    if val is None:
        return None
    if isinstance(val, bool):
        return 1.0 if val else 0.0
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip().replace(",", "")
    if not s or s.lower() in ("unlimited", "none", "-", "n/a", "null"):
        return None
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([KMGTPE]?)(?:i?B)?(?:/s)?$", s, re.IGNORECASE)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2).upper()
    return num * UNIT_MULT[unit]

def parse_mb_to_bytes(val):
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val) * 1024.0 * 1024.0
    s = str(val).strip().replace(",", "")
    if not s or s.lower() in ("unlimited", "none", "-", "n/a", "null"):
        return None
    if re.match(r"^[0-9]+(?:\.[0-9]+)?$", s):
        return float(s) * 1024.0 * 1024.0
    return parse_num(s)

def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def save_state(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)

def read_new_lines(log_path, state_entry):
    st = os.stat(log_path)
    inode = st.st_ino
    size = st.st_size
    if not state_entry.get("inode"):
        state_entry["inode"] = inode
        state_entry["offset"] = size
        return []
    offset = state_entry.get("offset", 0)
    if state_entry.get("inode") != inode or size < offset:
        offset = 0
    lines = []
    new_offset = offset
    if size > offset:
        with open(log_path, "rb") as f:
            f.seek(offset)
            raw = f.read()
        last_nl = raw.rfind(b"\n")
        if last_nl != -1:
            new_offset = offset + last_nl + 1
            lines = raw[:last_nl + 1].decode("utf-8", errors="ignore").splitlines()
    state_entry["inode"] = inode
    state_entry["offset"] = new_offset
    return lines

def load_userdomains():
    mapping = {}
    try:
        with open("/etc/userdomains", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if ":" in line:
                    dom, user = line.split(":", 1)
                    dom = dom.strip().lower()
                    user = user.strip()
                    if dom and dom != "*" and user and user != "nobody":
                        mapping[dom] = user
    except OSError:
        pass
    return mapping

def collect_exim_queue(lines):
    exim_bin = shutil.which("exim") or "/sbin/exim"
    exiqgrep_bin = shutil.which("exiqgrep") or "/sbin/exiqgrep"
    if not os.path.isfile(exim_bin):
        return
    total = int(run_cmd([exim_bin, "-bpc"], timeout=10).strip() or "0")
    add_header(lines, "cpanel_exim_queue_total", "gauge", "Total messages in Exim queue")
    add_metric(lines, "cpanel_exim_queue_total", total)
    frozen = None
    if total == 0:
        frozen = 0
    elif total < 20000 and os.path.isfile(exiqgrep_bin):
        out = run_cmd([exiqgrep_bin, "-z", "-c"], timeout=20).strip()
        m = re.search(r"(\d+)", out)
        frozen = int(m.group(1)) if m else 0
    if frozen is not None:
        add_header(lines, "cpanel_exim_queue_frozen", "gauge", "Frozen messages in Exim queue")
        add_metric(lines, "cpanel_exim_queue_frozen", frozen)
        add_header(lines, "cpanel_exim_queue_active", "gauge", "Active messages in Exim queue")
        add_metric(lines, "cpanel_exim_queue_active", max(0, total - frozen))

MAIL_PROVIDERS = (
    ("Gmail", re.compile(r" H=\S*\.google(?:mail)?\.com ", re.I)),
    ("Microsoft", re.compile(r" H=\S*\.(?:outlook|hotmail)\.com ", re.I)),
    ("Yahoo", re.compile(r" H=\S*\.yahoodns\.net ", re.I)),
)
REFUSED_RE = re.compile(r"\b[45]\.7\.\d|S3150|S3140|reputation|unsolicited|block ?list|spam|TSS\d\d|rate.limit", re.I)

def count_refusal(line, refused):
    for provider, rx in MAIL_PROVIDERS:
        m = rx.search(line)
        if m:
            if REFUSED_RE.search(line[m.end():]):
                refused[provider] = refused.get(provider, 0) + 1
            return

def most_domains_one_ip(smtp_ips):
    domains = {}
    for acct, ips in smtp_ips.items():
        for ip in ips:
            domains.setdefault(ip, set()).add(acct.rsplit("@", 1)[-1])
    return max((len(d) for d in domains.values()), default=0)

def collect_exim_log(lines, state):
    if not os.path.isfile("/var/log/exim_mainlog"):
        return
    exim_state = state.setdefault("exim", {"inode": 0, "offset": 0, "counters": {}, "user_sent": {}, "smtp_sent": {}})
    counters = exim_state.setdefault("counters", {})
    user_sent = exim_state.setdefault("user_sent", {})
    smtp_sent = exim_state.setdefault("smtp_sent", {})
    smtp_ips = exim_state.setdefault("smtp_ips", {})
    deferred_ids = exim_state.setdefault("deferred_ids", {})
    refused = exim_state.setdefault("refused", {})
    for provider, _ in MAIL_PROVIDERS:
        refused.setdefault(provider, 0)
    now = int(time.time())
    for k in ("accepted", "delivered", "deferred", "deferred_msgs", "failed", "bounces_in", "rejected", "auth_failed_535"):
        counters.setdefault(k, 0)
    new_lines = read_new_lines("/var/log/exim_mainlog", exim_state)
    if new_lines:
        udoms = load_userdomains()
        for line in new_lines:
            if " <= " in line:
                counters["accepted"] += 1
                # The subject is written by the sender, so never read fields from it
                meta = line.split(' T="', 1)[0]
                parts = meta.split()
                try:
                    idx = parts.index("<=")
                    sender = parts[idx + 1] if idx + 1 < len(parts) else ""
                except ValueError:
                    sender = ""
                if sender == "<>":
                    counters["bounces_in"] += 1
                elif "P=spam-scanner" not in parts:
                    # The spam scanner puts each message back in, which would count it twice
                    local_u = ""
                    for tok in parts:
                        if tok.startswith(("A=dovecot_login:", "A=dovecot_plain:", "A=courier_login:", "A=courier_plain:")):
                            acct = tok.split(":", 1)[1].lower()
                            if acct:
                                smtp_sent[acct] = smtp_sent.get(acct, 0) + 1
                                m = HOST_IP_RE.search(meta)
                                if m:
                                    seen = smtp_ips.setdefault(acct, {})
                                    if m.group(1) in seen or len(seen) < SMTP_IP_CAP:
                                        seen[m.group(1)] = now
                        elif tok.startswith("U=") and not local_u:
                            local_u = tok[2:]
                    matched_user = ""
                    if "@" in sender:
                        dom = sender.rsplit("@", 1)[1].strip("<>.,;").lower()
                        matched_user = udoms.get(dom, "")
                    if not matched_user and local_u and local_u not in ("mailnull", "root", "exim"):
                        matched_user = local_u
                    if matched_user:
                        user_sent[matched_user] = user_sent.get(matched_user, 0) + 1
            elif " => " in line:
                counters["delivered"] += 1
            elif " == " in line:
                counters["deferred"] += 1
                head = line.split(" == ", 1)[0].split()
                mid = head[-1] if len(head) >= 3 else ""
                if mid and mid not in deferred_ids:
                    counters["deferred_msgs"] += 1
                    deferred_ids[mid] = now
                    count_refusal(line, refused)
            elif " ** " in line:
                counters["failed"] += 1
                count_refusal(line, refused)
            if "rejected " in line:
                counters["rejected"] += 1
            low = line.lower()
            if "authenticator failed" in low or "535 incorrect authentication" in low:
                counters["auth_failed_535"] += 1
    if len(smtp_sent) > SMTP_STATE_KEEP:
        keep = sorted(smtp_sent.items(), key=lambda x: x[1], reverse=True)[:SMTP_STATE_KEEP]
        smtp_sent.clear()
        smtp_sent.update(keep)
    cut = now - SMTP_IP_WINDOW
    for acct in list(smtp_ips):
        kept = {ip: ts for ip, ts in smtp_ips[acct].items() if ts >= cut}
        if kept:
            smtp_ips[acct] = kept
        else:
            del smtp_ips[acct]
    if len(smtp_ips) > SMTP_STATE_KEEP:
        keep = sorted(smtp_ips.items(), key=lambda x: len(x[1]), reverse=True)[:SMTP_STATE_KEEP]
        smtp_ips.clear()
        smtp_ips.update(keep)
    dcut = now - DEFER_ID_KEEP
    for mid in [k for k, ts in deferred_ids.items() if ts < dcut]:
        del deferred_ids[mid]
    if len(deferred_ids) > DEFER_ID_CAP:
        keep = sorted(deferred_ids.items(), key=lambda x: x[1], reverse=True)[:DEFER_ID_CAP]
        deferred_ids.clear()
        deferred_ids.update(keep)
    add_header(lines, "cpanel_exim_events_total", "counter", "Exim mainlog event counts")
    for k, v in sorted(counters.items()):
        add_metric(lines, "cpanel_exim_events_total", v, {"event": k})
    add_header(lines, "cpanel_exim_sent_by_user_total", "counter", "Emails accepted per cPanel user")
    for u, v in sorted(user_sent.items(), key=lambda x: x[1], reverse=True):
        add_metric(lines, "cpanel_exim_sent_by_user_total", v, {"user": u})
    add_header(lines, "cpanel_exim_smtp_auth_sent_total", "counter", "Top 40 SMTP-authenticated sender accounts")
    for acct, v in sorted(smtp_sent.items(), key=lambda x: x[1], reverse=True)[:40]:
        add_metric(lines, "cpanel_exim_smtp_auth_sent_total", v, {"account": acct})
    add_header(lines, "cpanel_exim_smtp_auth_ips_24h", "gauge",
               "Distinct client IPs that sent mail through each SMTP login in the last 24h, top 40")
    for acct, ips in sorted(smtp_ips.items(), key=lambda x: len(x[1]), reverse=True)[:40]:
        add_metric(lines, "cpanel_exim_smtp_auth_ips_24h", len(ips), {"account": acct})
    add_header(lines, "cpanel_exim_refused_total", "counter", "Mail refused by a big provider for spam or reputation reasons")
    for provider, v in sorted(refused.items()):
        add_metric(lines, "cpanel_exim_refused_total", v, {"provider": provider})
    add_header(lines, "cpanel_exim_smtp_auth_domains_one_ip_24h", "gauge",
               "Most mail domains that one address logged in to and sent from in the last 24h")
    add_metric(lines, "cpanel_exim_smtp_auth_domains_one_ip_24h", most_domains_one_ip(smtp_ips))

def collect_litespeed(lines):
    if not os.path.isdir("/tmp/lshttpd"):
        return
    seen_real = set()
    files = []
    for name in os.listdir("/tmp/lshttpd"):
        if name == ".rtreport" or re.match(r"^\.rtreport\.\d+$", name):
            full = os.path.join("/tmp/lshttpd", name)
            real = os.path.realpath(full)
            if real not in seen_real and os.path.isfile(real):
                seen_real.add(real)
                files.append(real)
    if not files:
        return
    totals = {}
    req_global = {}
    vhosts = {}
    for fp in files:
        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if line.startswith("BPS_IN:") or line.startswith("MAXCONN:"):
                for k, v in re.findall(r"([A-Z_]+):\s*([0-9.]+)", line):
                    totals[k] = totals.get(k, 0.0) + float(v)
            elif line.startswith("REQ_RATE ["):
                m = re.match(r"^REQ_RATE \[(.*?)\]:\s*(.*)$", line)
                if not m:
                    continue
                vh, rest = m.group(1), m.group(2)
                kv = {k: float(v) for k, v in re.findall(r"([A-Z_]+):\s*([0-9.]+)", rest)}
                if vh == "":
                    for k, v in kv.items():
                        req_global[k] = req_global.get(k, 0.0) + v
                else:
                    clean = vh[5:] if vh.startswith("APVH_") else vh
                    clean = re.sub(r":\d+$", "", clean)
                    entry = vhosts.setdefault(clean, {"req_processing": 0.0, "req_per_sec": 0.0, "tot_reqs": 0.0})
                    entry["req_processing"] += kv.get("REQ_PROCESSING", 0.0)
                    entry["req_per_sec"] += kv.get("REQ_PER_SEC", 0.0)
                    entry["tot_reqs"] += kv.get("TOT_REQS", 0.0)
    add_header(lines, "cpanel_litespeed_workers", "gauge", "Number of LiteSpeed rtreport worker files")
    add_metric(lines, "cpanel_litespeed_workers", len(files))
    for key, metric in (
        ("BPS_IN", "cpanel_litespeed_bps_in"),
        ("BPS_OUT", "cpanel_litespeed_bps_out"),
        ("SSL_BPS_IN", "cpanel_litespeed_ssl_bps_in"),
        ("SSL_BPS_OUT", "cpanel_litespeed_ssl_bps_out"),
        ("MAXCONN", "cpanel_litespeed_max_connections"),
        ("MAXSSL_CONN", "cpanel_litespeed_max_ssl_connections"),
        ("PLAINCONN", "cpanel_litespeed_plain_connections"),
        ("SSLCONN", "cpanel_litespeed_ssl_connections"),
        ("IDLECONN", "cpanel_litespeed_idle_connections"),
        ("AVAILCONN", "cpanel_litespeed_avail_connections"),
        ("AVAILSSL", "cpanel_litespeed_avail_ssl_connections"),
    ):
        if key in totals:
            add_header(lines, metric, "gauge", f"LiteSpeed {key} from .rtreport")
            add_metric(lines, metric, totals[key])
    for key, metric, mtype in (
        ("REQ_PROCESSING", "cpanel_litespeed_req_processing", "gauge"),
        ("REQ_PER_SEC", "cpanel_litespeed_req_per_sec", "gauge"),
        ("TOT_REQS", "cpanel_litespeed_requests_total", "counter"),
        ("PUB_CACHE_HITS_PER_SEC", "cpanel_litespeed_pub_cache_hits_per_sec", "gauge"),
        ("TOTAL_PUB_CACHE_HITS", "cpanel_litespeed_pub_cache_hits_total", "counter"),
        ("PRIVATE_CACHE_HITS_PER_SEC", "cpanel_litespeed_private_cache_hits_per_sec", "gauge"),
        ("TOTAL_PRIVATE_CACHE_HITS", "cpanel_litespeed_private_cache_hits_total", "counter"),
        ("STATIC_HITS_PER_SEC", "cpanel_litespeed_static_hits_per_sec", "gauge"),
        ("TOTAL_STATIC_HITS", "cpanel_litespeed_static_hits_total", "counter"),
    ):
        if key in req_global:
            add_header(lines, metric, mtype, f"LiteSpeed {key} from .rtreport")
            add_metric(lines, metric, req_global[key])
    top_vh = sorted(vhosts.items(), key=lambda x: (x[1]["req_per_sec"], x[1]["req_processing"], x[1]["tot_reqs"]), reverse=True)[:25]
    add_header(lines, "cpanel_litespeed_vhost_req_per_sec", "gauge", "Requests per second for top 25 active LiteSpeed vhosts")
    add_header(lines, "cpanel_litespeed_vhost_req_processing", "gauge", "Active processing requests for top 25 active LiteSpeed vhosts")
    for vh, stats in top_vh:
        add_metric(lines, "cpanel_litespeed_vhost_req_per_sec", round(stats["req_per_sec"], 2), {"vhost": vh})
        add_metric(lines, "cpanel_litespeed_vhost_req_processing", int(stats["req_processing"]), {"vhost": vh})

def count_lsphp_workers(procs):
    parents = {ppid for _, ppid, _ in procs}
    users = {}
    for pid, _, user in procs:
        if pid in parents:
            continue
        users[user] = users.get(user, 0) + 1
    return users

def collect_php_workers(lines):
    fpm_pools = {}
    lsphp_procs = []
    fpm_total = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read()
            if not raw:
                continue
            parts = raw.decode("utf-8", errors="ignore").split("\x00")
            cmd0 = parts[0]
            if "php-fpm: pool " in cmd0 and "master process" not in cmd0:
                pool = cmd0.split("php-fpm: pool ", 1)[1].strip()
                fpm_total += 1
                fpm_pools[pool] = fpm_pools.get(pool, 0) + 1
            elif os.path.basename(cmd0).startswith("lsphp"):
                uid = None
                ppid = None
                with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="ignore") as sf:
                    for sline in sf:
                        if sline.startswith("PPid:"):
                            ppid = int(sline.split()[1])
                        elif sline.startswith("Uid:"):
                            uid = int(sline.split()[1])
                if uid is not None:
                    try:
                        user = pwd.getpwuid(uid).pw_name
                    except KeyError:
                        user = str(uid)
                    lsphp_procs.append((int(pid), ppid, user))
        except (FileNotFoundError, PermissionError, ProcessLookupError, ValueError):
            continue
    lsphp_users = count_lsphp_workers(lsphp_procs)
    lsphp_total = sum(lsphp_users.values())
    add_header(lines, "cpanel_php_workers_total", "gauge", "Total busy PHP worker processes")
    add_metric(lines, "cpanel_php_workers_total", fpm_total, {"type": "php-fpm"})
    add_metric(lines, "cpanel_php_workers_total", lsphp_total, {"type": "lsphp"})
    add_header(lines, "cpanel_php_fpm_workers", "gauge", "Active PHP-FPM workers per pool")
    for pool, cnt in sorted(fpm_pools.items(), key=lambda x: x[1], reverse=True)[:30]:
        add_metric(lines, "cpanel_php_fpm_workers", cnt, {"pool": pool})
    add_header(lines, "cpanel_lsphp_workers", "gauge", "Active LSPHP workers per user, idle parent processes excluded")
    for user, cnt in sorted(lsphp_users.items(), key=lambda x: x[1], reverse=True)[:30]:
        add_metric(lines, "cpanel_lsphp_workers", cnt, {"user": user})

def classify_lfd_line(line, events, blocks):
    low = line.lower()
    if "exim syntax errors" in low:
        events["exim_syntax_error"] += 1
    if "*whm/cpanel root access*" in low:
        events["whm_root_access"] += 1
    if "*ssh login*" in low:
        events["ssh_login"] += 1
    m = LFD_BLOCK_RE.search(line)
    if m:
        kind = "temp" if m.group(1) else "perm"
        trigger = m.group(2).upper()
        events["block_" + kind] += 1
        key = trigger + "|" + kind
        blocks[key] = blocks.get(key, 0) + 1
        if trigger == "LF_MODSEC":
            events["modsec_block"] += 1
        elif trigger in ("CT_LIMIT", "CT_PORTS"):
            events["conn_limit_block"] += 1
        elif trigger == "PS_LIMIT":
            events["portscan_block"] += 1
        elif trigger == "LF_DISTATTACK" or trigger.startswith("LF_DIST"):
            events["dist_attack_block"] += 1
    if "failed" in low and any(w in low for w in LFD_LOGIN_WORDS):
        events["failed_login"] += 1

def collect_csf_lfd(lines, state):
    deny_count = 0
    if os.path.isfile("/etc/csf/csf.deny"):
        with open("/etc/csf/csf.deny", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if re.match(r"^[0-9a-fA-F]", line):
                    deny_count += 1
    temp_count = 0
    if os.path.isfile("/etc/csf/csf.tempban"):
        with open("/etc/csf/csf.tempban", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    temp_count += 1
    add_header(lines, "cpanel_csf_deny_entries", "gauge", "Active permanent IP entries in csf.deny")
    add_metric(lines, "cpanel_csf_deny_entries", deny_count)
    add_header(lines, "cpanel_csf_tempban_entries", "gauge", "Active temporary bans in csf.tempban")
    add_metric(lines, "cpanel_csf_tempban_entries", temp_count)
    lfd_state = state.setdefault("lfd", {"inode": 0, "offset": 0, "events": {}, "blocks": {}})
    events = lfd_state.setdefault("events", {})
    blocks = lfd_state.setdefault("blocks", {})
    for k in ("block_perm", "block_temp", "failed_login", "whm_root_access", "ssh_login", "exim_syntax_error",
              "modsec_block", "conn_limit_block", "portscan_block", "dist_attack_block"):
        events.setdefault(k, 0)
    if os.path.isfile("/var/log/lfd.log"):
        for line in read_new_lines("/var/log/lfd.log", lfd_state):
            classify_lfd_line(line, events, blocks)
    add_header(lines, "cpanel_lfd_events_total", "counter", "LFD log event counts")
    for k, v in sorted(events.items()):
        add_metric(lines, "cpanel_lfd_events_total", v, {"event": k})
    add_header(lines, "cpanel_lfd_blocks_total", "counter", "LFD blocks by trigger and kind")
    for key, v in sorted(blocks.items()):
        trigger, kind = key.split("|", 1)
        add_metric(lines, "cpanel_lfd_blocks_total", v, {"trigger": trigger, "kind": kind})

def collect_lve(lines):
    lve_bin = shutil.which("lveinfo") or "/sbin/lveinfo"
    if not os.path.isfile(lve_bin):
        return
    raw = run_cmd([lve_bin, "--period", "5m", "--limit", "0", "--json"], timeout=30)
    data = json.loads(raw)
    if isinstance(data, dict):
        rows = data.get("data") or data.get("items") or data.get("lves") or data.get("results") or []
    elif isinstance(data, list):
        rows = data
    else:
        rows = []
    fault_totals = {"ep": 0, "pmem": 0, "vmem": 0, "nproc": 0, "cpu": 0, "io": 0, "iops": 0}
    user_faults = []
    cpu_rows = []
    ep_rows = []
    pmem_rows = []
    reported = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        rm = {str(k).lower(): v for k, v in row.items()}
        uid_val = rm.get("id")
        if uid_val is None:
            continue
        uid_str = str(uid_val).strip()
        try:
            user = pwd.getpwuid(int(uid_str)).pw_name
        except (ValueError, KeyError):
            user = uid_str
        reported += 1
        for res_key, col_key in (
            ("ep", "epf"),
            ("pmem", "pmemf"),
            ("vmem", "vmemf"),
            ("nproc", "nprocf"),
            ("cpu", "cpuf"),
            ("io", "iof"),
            ("iops", "iopsf"),
        ):
            val = parse_num(rm.get(col_key))
            if val is not None and val > 0:
                iv = int(val)
                fault_totals[res_key] += iv
                user_faults.append((user, uid_str, res_key, iv))
        acpu = parse_num(rm.get("acpu"))
        lcpu = parse_num(rm.get("lcpu"))
        if acpu is not None:
            cpu_rows.append((user, uid_str, acpu, lcpu))
        mep = parse_num(rm.get("mep"))
        lep = parse_num(rm.get("lep"))
        if mep is not None:
            ep_rows.append((user, uid_str, mep, lep))
        apmem = parse_num(rm.get("apmem"))
        lpmem = parse_num(rm.get("lpmem"))
        if apmem is not None:
            pmem_rows.append((user, uid_str, apmem, lpmem))
    if rows and reported == 0:
        raise RuntimeError(f"unexpected lveinfo json keys: {list(rows[0].keys())[:10]}")
    add_header(lines, "cpanel_lve_users_reported", "gauge", "Number of LVE accounts returned by lveinfo 5m window")
    add_metric(lines, "cpanel_lve_users_reported", reported)
    add_header(lines, "cpanel_lve_faults_total_5m", "gauge", "Total CloudLinux LVE faults across accounts in last 5m")
    for k, v in sorted(fault_totals.items()):
        add_metric(lines, "cpanel_lve_faults_total_5m", v, {"resource": k})
    add_header(lines, "cpanel_lve_faults_5m", "gauge", "Non-zero CloudLinux LVE faults per account in last 5m")
    for user, uid_str, res_key, iv in user_faults:
        add_metric(lines, "cpanel_lve_faults_5m", iv, {"user": user, "uid": uid_str, "resource": res_key})
    add_header(lines, "cpanel_lve_cpu_avg_5m", "gauge", "CloudLinux LVE average CPU in last 5m")
    add_header(lines, "cpanel_lve_cpu_limit", "gauge", "CloudLinux LVE CPU limit")
    for user, uid_str, acpu, lcpu in cpu_rows:
        add_metric(lines, "cpanel_lve_cpu_avg_5m", acpu, {"user": user, "uid": uid_str})
        if lcpu is not None:
            add_metric(lines, "cpanel_lve_cpu_limit", lcpu, {"user": user, "uid": uid_str})
    add_header(lines, "cpanel_lve_ep_max_5m", "gauge", "CloudLinux LVE peak entry processes in last 5m")
    add_header(lines, "cpanel_lve_ep_limit", "gauge", "CloudLinux LVE entry process limit")
    for user, uid_str, mep, lep in ep_rows:
        add_metric(lines, "cpanel_lve_ep_max_5m", mep, {"user": user, "uid": uid_str})
        if lep is not None:
            add_metric(lines, "cpanel_lve_ep_limit", lep, {"user": user, "uid": uid_str})
    add_header(lines, "cpanel_lve_pmem_avg_bytes_5m", "gauge", "CloudLinux LVE average physical memory in last 5m")
    add_header(lines, "cpanel_lve_pmem_limit_bytes", "gauge", "CloudLinux LVE physical memory limit")
    for user, uid_str, apmem, lpmem in pmem_rows:
        add_metric(lines, "cpanel_lve_pmem_avg_bytes_5m", apmem, {"user": user, "uid": uid_str})
        if lpmem is not None:
            add_metric(lines, "cpanel_lve_pmem_limit_bytes", lpmem, {"user": user, "uid": uid_str})

def summarize_imunify(data):
    if isinstance(data, dict):
        items = data.get("items")
        listed = data.get("max_count")
        agent_count = data.get("malicious_count")
    else:
        items = data
        listed = None
        agent_count = None
    if not isinstance(items, list):
        items = []
    if listed is None:
        listed = len(items)
    by_status = {}
    unresolved = 0
    for it in items:
        if not isinstance(it, dict):
            continue
        st = str(it.get("status") or "unknown")
        by_status[st] = by_status.get(st, 0) + 1
        if st not in IMUNIFY_RESOLVED:
            unresolved += 1
    return {
        "listed": int(listed),
        "fetched": len(items),
        "unresolved": unresolved,
        "by_status": by_status,
        "agent_count": agent_count,
    }

def collect_imunify360(lines):
    im_bin = shutil.which("imunify360-agent") or "/bin/imunify360-agent"
    if not os.path.isfile(im_bin):
        return
    raw = run_cmd([im_bin, "malware", "malicious", "list", "--json", "--limit", "100000"], timeout=90)
    s = summarize_imunify(json.loads(raw))
    add_header(lines, "cpanel_imunify360_malicious_files", "gauge", "Imunify360 malicious files not yet cleaned or removed")
    add_metric(lines, "cpanel_imunify360_malicious_files", s["unresolved"])
    add_header(lines, "cpanel_imunify360_listed_total", "gauge", "All entries in the Imunify360 malicious list, history included")
    add_metric(lines, "cpanel_imunify360_listed_total", s["listed"])
    add_header(lines, "cpanel_imunify360_files_by_status", "gauge", "Imunify360 malicious list entries by status")
    for st, cnt in sorted(s["by_status"].items()):
        add_metric(lines, "cpanel_imunify360_files_by_status", cnt, {"status": st})
    if isinstance(s["agent_count"], (int, float)):
        add_header(lines, "cpanel_imunify360_agent_malicious_count", "gauge", "malicious_count field reported by imunify360-agent")
        add_metric(lines, "cpanel_imunify360_agent_malicious_count", s["agent_count"])
    if s["fetched"] < s["listed"]:
        raise RuntimeError(f"imunify returned {s['fetched']} of {s['listed']} entries")

def collect_quotas(lines):
    whm_bin = "/usr/local/cpanel/bin/whmapi1"
    if not os.path.isfile(whm_bin):
        return
    raw = run_cmd([whm_bin, "--output=json", "listaccts"], timeout=45)
    data = json.loads(raw)
    accts = data.get("data", {}).get("acct", [])
    total = 0
    suspended = 0
    disk_used_rows = []
    disk_lim_rows = []
    ino_used_rows = []
    ino_lim_rows = []
    susp_rows = []
    for a in accts:
        user = a.get("user")
        if not user:
            continue
        total += 1
        is_susp = 1 if int(a.get("suspended", 0) or 0) else 0
        suspended += is_susp
        susp_rows.append((user, is_susp))
        du = parse_mb_to_bytes(a.get("diskused"))
        dl = parse_mb_to_bytes(a.get("disklimit"))
        if du is not None:
            disk_used_rows.append((user, du))
        if dl is not None and dl > 0:
            disk_lim_rows.append((user, dl))
        iu = parse_num(a.get("inodesused"))
        il = parse_num(a.get("inodeslimit"))
        if iu is not None:
            ino_used_rows.append((user, iu))
        if il is not None and il > 0:
            ino_lim_rows.append((user, il))
    add_header(lines, "cpanel_accounts_total", "gauge", "Total cPanel accounts")
    add_metric(lines, "cpanel_accounts_total", total)
    add_header(lines, "cpanel_accounts_suspended_total", "gauge", "Total suspended cPanel accounts")
    add_metric(lines, "cpanel_accounts_suspended_total", suspended)
    add_header(lines, "cpanel_account_suspended", "gauge", "Whether cPanel account is suspended")
    for user, v in susp_rows:
        add_metric(lines, "cpanel_account_suspended", v, {"user": user})
    add_header(lines, "cpanel_account_disk_used_bytes", "gauge", "cPanel account disk usage in bytes")
    for user, v in disk_used_rows:
        add_metric(lines, "cpanel_account_disk_used_bytes", v, {"user": user})
    add_header(lines, "cpanel_account_disk_limit_bytes", "gauge", "Finite cPanel account disk quota in bytes")
    for user, v in disk_lim_rows:
        add_metric(lines, "cpanel_account_disk_limit_bytes", v, {"user": user})
    add_header(lines, "cpanel_account_inodes_used", "gauge", "cPanel account inode usage")
    for user, v in ino_used_rows:
        add_metric(lines, "cpanel_account_inodes_used", v, {"user": user})
    add_header(lines, "cpanel_account_inodes_limit", "gauge", "Finite cPanel account inode quota")
    for user, v in ino_lim_rows:
        add_metric(lines, "cpanel_account_inodes_limit", v, {"user": user})

def count_entries(path, cap):
    n = 0
    with os.scandir(path) as it:
        for _ in it:
            n += 1
            if n >= cap:
                break
    return n

def collect_system_mail(lines):
    if not os.path.isdir(CPANEL_USERS_DIR):
        return
    cache = load_state(SYSMAIL_CACHE)
    if time.time() - float(cache.get("ts", 0)) >= SYSMAIL_INTERVAL:
        counts = {}
        partial = 0
        start = time.time()
        for user in sorted(os.listdir(CPANEL_USERS_DIR)):
            if user == "system" or not re.match(r"^[a-z0-9][a-z0-9_-]*$", user):
                continue
            if time.time() - start > SYSMAIL_BUDGET:
                partial = 1
                break
            try:
                home = pwd.getpwnam(user).pw_dir
            except KeyError:
                continue
            mail_dir = os.path.join(home, "mail")
            new_dir = os.path.join(mail_dir, "new")
            try:
                if os.path.islink(mail_dir) or os.path.islink(new_dir) or not os.path.isdir(new_dir):
                    continue
                n = count_entries(new_dir, SYSMAIL_CAP)
            except OSError:
                continue
            if n:
                counts[user] = n
        cache = {"ts": time.time(), "counts": counts, "partial": partial}
        save_state(SYSMAIL_CACHE, cache)
    add_header(lines, "cpanel_account_system_mail_unread", "gauge",
               "Unread messages in the account's own system mailbox (cron output and the like), top 30, checked hourly")
    for user, n in sorted(cache.get("counts", {}).items(), key=lambda x: x[1], reverse=True)[:30]:
        add_metric(lines, "cpanel_account_system_mail_unread", n, {"user": user})
    add_header(lines, "cpanel_system_mail_scan_partial", "gauge", "1 if the last hourly system mailbox scan ran out of time")
    add_metric(lines, "cpanel_system_mail_scan_partial", int(cache.get("partial", 0)))

def account_domains(user):
    domains = set()
    with open(os.path.join(CPANEL_USERS_DIR, user), "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"^DNS\d*=([A-Za-z0-9._-]+)\s*$", line)
            if m and not m.group(1).startswith("."):
                domains.add(m.group(1).lower())
    return domains

def count_mailboxes(etc_dir, domain):
    # The account owns these paths, so never follow a link or block on a pipe as root
    dom_dir = os.path.join(etc_dir, domain)
    if os.path.islink(dom_dir):
        return 0
    try:
        fd = os.open(os.path.join(dom_dir, "passwd"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError):
        return 0
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return 0
        return sum(1 for line in f.read(MAILBOX_FILE_CAP).splitlines() if b":" in line)

def collect_mailboxes(lines):
    if not os.path.isdir(CPANEL_USERS_DIR):
        return
    rows = []
    for user in sorted(os.listdir(CPANEL_USERS_DIR)):
        if user == "system" or not re.match(r"^[a-z0-9][a-z0-9_-]*$", user):
            continue
        try:
            etc_dir = os.path.join(pwd.getpwnam(user).pw_dir, "etc")
            if os.path.islink(etc_dir):
                continue
            rows.append((user, sum(count_mailboxes(etc_dir, d) for d in account_domains(user))))
        except (KeyError, OSError):
            continue
    add_header(lines, "cpanel_account_mailboxes", "gauge", "Email accounts (mailboxes) created in the cPanel account, all its domains")
    for user, n in rows:
        add_metric(lines, "cpanel_account_mailboxes", n, {"user": user})

def public_ipv4(val):
    try:
        ip = ipaddress.ip_address(str(val).strip())
    except ValueError:
        return None
    if ip.version != 4 or not ip.is_global:
        return None
    return str(ip)

def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""

def rbl_sending_ips():
    main = read_text("/var/cpanel/mainip").strip()
    if not main:
        m = re.search(r"^ADDR\s+(\S+)", read_text("/etc/wwwacct.conf"), re.MULTILINE)
        main = m.group(1) if m else ""
    nat = {}
    for line in read_text("/var/cpanel/cpnat").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            nat[parts[0]] = parts[1]
    found = []
    seen = set()
    def add(val, source):
        ip = public_ipv4(nat.get(val.strip(), val))
        if ip and ip not in seen:
            seen.add(ip)
            found.append((ip, source))
    if main:
        add(main, "main")
    local = local_ipv4s()
    for line in read_text("/etc/mailips").splitlines():
        if ":" in line:
            val = line.rsplit(":", 1)[1].strip()
            if local and val not in local:
                continue
            add(val, "mailips")
    return found

def local_ipv4s():
    try:
        ip_bin = shutil.which("ip") or ("/sbin/ip" if os.path.isfile("/sbin/ip") else "/usr/sbin/ip")
        out = run_cmd([ip_bin, "-o", "-4", "addr", "show"], timeout=5)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return set()
    return set(re.findall(r"\binet\s+([0-9.]+)/", out))

def rbl_resolvers():
    servers = []
    for line in read_text(RBL_RESOLVERS_FILE).splitlines():
        parts = line.split()
        if parts and not parts[0].startswith("#"):
            servers.append(parts[0])
    if not servers:
        for line in read_text("/etc/resolv.conf").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1])
    good = []
    for s in servers:
        try:
            ipaddress.ip_address(s)
            good.append(s)
        except ValueError:
            continue
    return good[:3] or ["127.0.0.1"]

def dns_skip_name(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += n + 1

def dns_read_name(data, off):
    labels = []
    end = None
    for _ in range(64):
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | data[off + 1]
            continue
        labels.append(data[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += n + 1
    return ".".join(labels), (end if end is not None else off)

def dns_query_a(name, servers, timeout=RBL_TIMEOUT, qtype=1, rd=True):
    qid = int.from_bytes(os.urandom(2), "big")
    q = struct.pack(">HHHHHH", qid, 0x0100 if rd else 0, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        b = label.encode("ascii")
        q += bytes([len(b)]) + b
    q += b"\x00" + struct.pack(">HH", qtype, 1)
    last = "no resolver"
    for srv in servers:
        fam = socket.AF_INET6 if ":" in srv else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_DGRAM)
        try:
            sock.sendto(q, (srv, 53))
            deadline = time.time() + timeout
            data = None
            while data is None:
                left = deadline - time.time()
                if left <= 0:
                    raise socket.timeout("timeout")
                sock.settimeout(left)
                pkt, addr = sock.recvfrom(4096)
                if len(pkt) >= 12 and struct.unpack(">H", pkt[:2])[0] == qid:
                    data = pkt
        except (OSError, ValueError) as exc:
            last = f"{srv}: {exc}"
            continue
        finally:
            sock.close()
        try:
            _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
            rcode = flags & 0x0F
            if rcode == 3:
                return ("nx", [])
            if rcode != 0:
                last = f"{srv}: rcode {rcode}"
                continue
            off = 12
            for _ in range(qd):
                off = dns_skip_name(data, off) + 4
            answers = []
            for _ in range(an):
                off = dns_skip_name(data, off)
                rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
                off += 10
                if qtype == 1 and rtype == 1 and rdlen == 4:
                    answers.append(socket.inet_ntoa(data[off:off + 4]))
                elif qtype == 2 and rtype == 2:
                    answers.append(dns_read_name(data, off)[0])
                off += rdlen
            return ("ok", answers)
        except (IndexError, struct.error) as exc:
            last = f"{srv}: bad reply {exc}"
            continue
    return ("fail", [last])

def rbl_classify(result, codes):
    status, answers = result
    if status == "nx":
        return 0
    if status != "ok":
        return None
    listed = 0
    for a in answers:
        parts = a.split(".")
        if parts[:3] != ["127", "0", "0"]:
            return None
        last = int(parts[3])
        if codes is None:
            if last < 2:
                return None
            listed = 1
        elif last in codes:
            listed = 1
    return listed

def rbl_lists():
    lists = list(RBL_LISTS)
    key = read_text(RBL_SPAMHAUS_KEY_FILE).strip().lower()
    if re.match(r"^[a-z0-9]{8,64}$", key):
        lists[0] = (lists[0][0], key + ".zen.dq.spamhaus.net", lists[0][2])
    return lists

def rbl_direct_servers(zone, resolvers):
    # Spamhaus refuses public resolvers, so ask its own nameservers directly
    status, names = dns_query_a(zone, resolvers, qtype=2)
    if status != "ok" or not names:
        return []
    found = []
    for ns in sorted(names):
        st, addrs = dns_query_a(ns, resolvers)
        if st == "ok":
            found.extend(a for a in addrs if a not in found)
        if len(found) >= 3:
            break
    return found[:3]

def rbl_check(ips, lists):
    servers = rbl_resolvers()
    per_list = {}
    for name, zone, _ in lists:
        per_list[name] = (servers, True)
        if zone == "zen.spamhaus.org":
            direct = rbl_direct_servers(zone, servers)
            if direct:
                per_list[name] = (direct, False)
    jobs = []
    for name, zone, _ in lists:
        jobs.append((name, "test_listed", "2.0.0.127." + zone))
        jobs.append((name, "test_clean", "1.0.0.127." + zone))
        for ip, _ in ips:
            jobs.append((name, ip, ".".join(reversed(ip.split("."))) + "." + zone))
    def ask(name, qname):
        srv, rd = per_list[name]
        return dns_query_a(qname, srv, rd=rd)
    with ThreadPoolExecutor(max_workers=RBL_WORKERS) as pool:
        futs = [(name, what, pool.submit(ask, name, qname)) for name, what, qname in jobs]
        raw = {(name, what): fut.result() for name, what, fut in futs}
        for _ in range(2):
            again = [(name, what, qname) for name, what, qname in jobs if raw[(name, what)][0] == "fail"]
            if not again:
                break
            time.sleep(3)
            futs = [(name, what, pool.submit(ask, name, qname)) for name, what, qname in again]
            for name, what, fut in futs:
                raw[(name, what)] = fut.result()
    ok = {}
    listed = {}
    notes = {}
    for name, zone, codes in lists:
        t1 = rbl_classify(raw[(name, "test_listed")], codes)
        t0 = rbl_classify(raw[(name, "test_clean")], codes)
        healthy = t1 == 1 and t0 == 0
        all_ok = healthy
        listed[name] = {}
        for ip, _ in ips:
            v = rbl_classify(raw[(name, ip)], codes)
            if v is None:
                all_ok = False
            elif healthy:
                listed[name][ip] = v
        ok[name] = 1 if all_ok else 0
        if not all_ok:
            notes[name] = {"test_listed": raw[(name, "test_listed")], "test_clean": raw[(name, "test_clean")]}
    direct = {name: srv for name, (srv, rd) in per_list.items() if not rd}
    return {"ts": time.time(), "ok": ok, "listed": listed, "notes": notes, "resolvers": servers, "direct": direct}

def collect_rbl(lines, force=False):
    if not any(os.path.exists(p) for p in ("/var/cpanel/mainip", "/etc/wwwacct.conf", "/etc/mailips")):
        return None
    ips = rbl_sending_ips()
    if not ips:
        raise RuntimeError("no public sending IPv4 found in /var/cpanel/mainip, /etc/wwwacct.conf or /etc/mailips")
    lists = rbl_lists()
    sig = "|".join(ip for ip, _ in ips) + "/" + "|".join(z for _, z, _ in lists)
    cache = load_state(RBL_CACHE)
    fresh = cache.get("sig") == sig and time.time() - float(cache.get("ts", 0)) < RBL_INTERVAL
    if force or not fresh:
        cache = rbl_check(ips, lists)
        cache["sig"] = sig
        os.makedirs(STATE_DIR, exist_ok=True)
        save_state(RBL_CACHE, cache)
    add_header(lines, "cpanel_rbl_ip_info", "gauge", "Outbound mail IPs checked against DNS blacklists")
    for ip, source in ips:
        add_metric(lines, "cpanel_rbl_ip_info", 1, {"ip": ip, "source": source})
    add_header(lines, "cpanel_rbl_check_ok", "gauge", "1 if every lookup on this blacklist worked on the last check, 0 if any failed")
    for name, _, _ in lists:
        add_metric(lines, "cpanel_rbl_check_ok", int(cache["ok"].get(name, 0)), {"list": name})
    add_header(lines, "cpanel_rbl_listed", "gauge", "1 if the IP is listed on the blacklist, absent if the lookup failed")
    for name, _, _ in lists:
        for ip, _ in ips:
            v = cache["listed"].get(name, {}).get(ip)
            if v is not None:
                add_metric(lines, "cpanel_rbl_listed", int(v), {"ip": ip, "list": name})
    add_header(lines, "cpanel_rbl_last_check_timestamp_seconds", "gauge", "Unix time of the last real blacklist lookup")
    add_metric(lines, "cpanel_rbl_last_check_timestamp_seconds", int(cache["ts"]))
    return cache

def run_rbl_now():
    lines = []
    cache = collect_rbl(lines, force=True)
    if cache is None:
        print("not a cPanel server, nothing to check")
        return 0
    print("resolvers: " + " ".join(cache.get("resolvers", [])))
    for name, srv in sorted(cache.get("direct", {}).items()):
        print(f"{name} asked directly at: " + " ".join(srv))
    for name, note in sorted(cache.get("notes", {}).items()):
        print(f"check failed on {name}: test 127.0.0.2 gave {note['test_listed']}, test 127.0.0.1 gave {note['test_clean']}")
    print("\n".join(l for l in lines if not l.startswith("# ")))
    return 0

HEALTH_CACHE = os.path.join(STATE_DIR, "health_cache.json")
AUDIT_REPORT = os.path.join(STATE_DIR, "audit_report.txt")
AUDIT_CONF = "/etc/cpanel_audit.json"
TLS_DIR = "/var/cpanel/ssl/apache_tls"
TLS_INTERVAL = 3600
TLS_WARN_DAYS = 14
TLS_LIST_CAP = 30
BACKUP_INTERVAL = 900
BACKUP_JOB_CAP = 50
PACKAGE_INTERVAL = 6 * 3600
UPDATES_RETRY = 3600
NEW_WINDOW = 86400
SUSPENDED_DIR = "/var/cpanel/suspended"
FTP_DIR = "/etc/proftpd"
TOKEN_DIR = "/var/cpanel/authn/api_tokens_v2/cpanel"
SITES_INTERVAL = 3600
BIG_LOG_BYTES = 1024 ** 3
BIG_LOG_CAP = 30
BUSY_LOAD_PER_CORE = 1.5
BUSY_MAX_WAIT = 4
SPREAD_SECONDS = 50
CPU_SHARE = 0.7
CPU_SECONDS = 900
SYSTEM_PREFIXES = ("/usr/", "/opt/", "/bin/", "/sbin/", "/lib/", "/lib64/")
PACKAGE_RE = re.compile(
    r"^(?:ea-apache24|ea-nginx|ea-modsec\S*|ea-php\d+|ea-php\d+-php-(?:ioncube\d*|imagick|redis|memcached|opcache)"
    r"|alt-php\d+|alt-php\d+-pecl-ext|mysql-community-server|MariaDB-server|mariadb-server|cl-MySQL\d+-server"
    r"|cl-MariaDB\d+-server|redis|valkey|memcached|(?:cpanel-)?exim|(?:cpanel-)?dovecot|pdns|(?:cpanel-)?pdns|bind"
    r"|pure-ftpd|proftpd|openssl|openssh-server|sudo|polkit|glibc|imunify360-firewall|imunify-antivirus|kernelcare"
    r"|jetbackup5\S*|lvemanager|lve-utils|cagefs|wp-toolkit-cpanel)$")

def server_busy():
    return os.getloadavg()[0] > (os.cpu_count() or 1) * BUSY_LOAD_PER_CORE

def is_due(entry, interval):
    # Heavy checks wait while the server is overloaded, but never longer than BUSY_MAX_WAIT times their interval
    if not entry:
        return True
    age = time.time() - entry.get("ts", 0)
    if 0 <= age < interval:
        return False
    return not (interval <= age < interval * BUSY_MAX_WAIT and server_busy())

def start_delay(host):
    # The same few seconds every time for one server, different between servers
    return int(hashlib.sha256(host.encode("utf-8")).hexdigest(), 16) % SPREAD_SECONDS

def add_run_info(lines, mode, started):
    add_header(lines, "cpanel_collector_last_run_timestamp_seconds", "gauge", "Unix timestamp of last collector run")
    add_metric(lines, "cpanel_collector_last_run_timestamp_seconds", int(time.time()), {"mode": mode})
    add_header(lines, "cpanel_collector_duration_seconds", "gauge", "How long the last collector run took")
    add_metric(lines, "cpanel_collector_duration_seconds", round(time.monotonic() - started, 2), {"mode": mode})

def load_json_cache(key, interval):
    entry = load_state(HEALTH_CACHE).get(key) or {}
    return None if is_due(entry, interval) else entry.get("data")

def save_json_cache(key, data):
    cache = load_state(HEALTH_CACHE)
    cache[key] = {"ts": time.time(), "data": data}
    save_state(HEALTH_CACHE, cache)

def collect_mysql(lines):
    bin_path = shutil.which("mysql") or shutil.which("mariadb")
    if not bin_path:
        return
    wanted = {
        "threads_connected": ("cpanel_mysql_connections", "gauge", "Open MySQL connections"),
        "threads_running": ("cpanel_mysql_threads_running", "gauge", "MySQL queries running right now"),
        "max_connections": ("cpanel_mysql_connections_limit", "gauge", "Most MySQL connections allowed"),
        "slow_queries": ("cpanel_mysql_slow_queries_total", "counter", "Slow MySQL queries since start"),
        "aborted_connects": ("cpanel_mysql_aborted_connects_total", "counter", "Failed MySQL connection attempts since start"),
        "uptime": ("cpanel_mysql_uptime_seconds", "gauge", "Seconds since MySQL started"),
    }
    out = run_cmd([bin_path, "-N", "-B", "-e", "SHOW GLOBAL STATUS; SHOW GLOBAL VARIABLES LIKE 'max_connections'"], timeout=15)
    for row in out.splitlines():
        parts = row.split("\t")
        if len(parts) == 2 and parts[0].lower() in wanted and parts[1].isdigit():
            name, mtype, text = wanted.pop(parts[0].lower())
            add_header(lines, name, mtype, text)
            add_metric(lines, name, parts[1])

def parse_when(val):
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return int(val) if val > 0 else None
    s = str(val).strip()
    if s.isdigit():
        return int(s) or None
    m = re.match(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?$", s)
    if not m:
        return None
    parsed = calendar.timegm(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S"))
    zone = m.group(3)
    if zone and zone != "Z":
        digits = zone[1:].replace(":", "")
        shift = int(digits[:2]) * 3600 + int(digits[2:]) * 60
        parsed += -shift if zone[0] == "+" else shift
    return parsed

def find_jobs(node):
    if isinstance(node, list):
        if node and all(isinstance(x, dict) and "last_run" in x for x in node):
            return node
        node = [x for x in node if isinstance(x, (dict, list))]
    elif isinstance(node, dict):
        node = list(node.values())
    else:
        return None
    for child in node:
        found = find_jobs(child)
        if found:
            return found
    return None

def collect_backups(lines):
    bin_path = shutil.which("jetbackup5api") or "/usr/bin/jetbackup5api"
    if not os.path.exists(bin_path):
        return
    jobs = load_json_cache("backups", BACKUP_INTERVAL)
    if jobs is None:
        data = json.loads(run_cmd([bin_path, "-F", "listBackupJobs", "-O", "json"], timeout=60))
        jobs = []
        for job in (find_jobs(data) or [])[:BACKUP_JOB_CAP]:
            jobs.append({"name": str(job.get("name") or job.get("_id") or "unnamed"),
                         "last": parse_when(job.get("last_run")),
                         "off": 1 if job.get("disabled") in (True, 1, "1") else 0})
        save_json_cache("backups", jobs)
    add_header(lines, "cpanel_backup_jobs", "gauge", "JetBackup jobs found")
    add_metric(lines, "cpanel_backup_jobs", len(jobs))
    add_header(lines, "cpanel_backup_job_last_run_timestamp_seconds", "gauge", "When the JetBackup job last ran, not proof that it succeeded (0 = never or unknown)")
    seen = {}
    for job in jobs:
        seen[job["name"]] = seen.get(job["name"], 0) + 1
        job["label"] = job["name"] if seen[job["name"]] == 1 else f"{job['name']} ({seen[job['name']]})"
        add_metric(lines, "cpanel_backup_job_last_run_timestamp_seconds", job["last"] or 0, {"job_name": job["label"]})
    add_header(lines, "cpanel_backup_job_disabled", "gauge", "1 if the JetBackup job is switched off")
    for job in jobs:
        add_metric(lines, "cpanel_backup_job_disabled", job["off"], {"job_name": job["label"]})

def cert_end(path):
    out = run_cmd(["openssl", "x509", "-noout", "-enddate", "-in", path], timeout=10)
    return calendar.timegm(time.strptime(out.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y GMT"))

def collect_tls(lines):
    if not os.path.isdir(TLS_DIR):
        return
    certs = load_json_cache("tls", TLS_INTERVAL)
    if certs is None:
        old = load_state(HEALTH_CACHE).get("tls_files") or {}
        domains = load_userdomains()
        certs = {}
        for name in sorted(os.listdir(TLS_DIR)):
            path = os.path.join(TLS_DIR, name, "combined")
            if name.lower() not in domains or not os.path.isfile(path):
                continue
            mtime = int(os.stat(path).st_mtime)
            known = old.get(name)
            if known and known[0] == mtime:
                certs[name] = known
                continue
            try:
                certs[name] = [mtime, cert_end(path)]
            except (RuntimeError, ValueError, IndexError, subprocess.TimeoutExpired):
                continue
        cache = load_state(HEALTH_CACHE)
        cache["tls_files"] = certs
        cache["tls"] = {"ts": time.time(), "data": certs}
        save_state(HEALTH_CACHE, cache)
    now = time.time()
    left = sorted((entry[1] - now, name) for name, entry in certs.items())
    add_header(lines, "cpanel_tls_certificates", "gauge", "SSL certificates by state")
    add_metric(lines, "cpanel_tls_certificates", sum(1 for d, _ in left if d <= 0), {"state": "expired"})
    add_metric(lines, "cpanel_tls_certificates", sum(1 for d, _ in left if 0 < d <= TLS_WARN_DAYS * 86400), {"state": "expiring"})
    add_metric(lines, "cpanel_tls_certificates", sum(1 for d, _ in left if d > TLS_WARN_DAYS * 86400), {"state": "ok"})
    soon = [(d, n) for d, n in left if 0 < d <= TLS_WARN_DAYS * 86400][:TLS_LIST_CAP]
    add_header(lines, "cpanel_tls_expiry_timestamp_seconds", "gauge", "When the certificate ends, only those about to expire")
    for _, name in soon:
        add_metric(lines, "cpanel_tls_expiry_timestamp_seconds", certs[name][1], {"domain": name})

# Exit code 7 = no address answered. Any other code, a crash included, counts as open
PORT_PROBE = """import socket, sys
for ip in sys.argv[1:]:
    try:
        socket.create_connection((ip, 9100), 5).close()
    except OSError:
        continue
    sys.exit(3)
sys.exit(7)
"""

def drop_root():
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)

def closed_to_accounts():
    # Try the port as an ordinary user, on every local address an account could use
    ips = ["127.0.0.1", "::1"]
    main_ip = read_text("/var/cpanel/mainip").strip()
    if main_ip:
        ips.append(main_ip)
    try:
        res = subprocess.run([sys.executable, "-I", "-c", PORT_PROBE] + ips, cwd="/", preexec_fn=drop_root,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return res.returncode == 7

def metrics_locked():
    # Safe to publish: the page asks for a password, or it works for root and ordinary users cannot open it
    conn = http.client.HTTPConnection("127.0.0.1", 9100, timeout=10)
    try:
        conn.request("HEAD", "/")
        status = conn.getresponse().status
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()
    return status == 401 or (status == 200 and closed_to_accounts())

def audit_conf():
    if not os.path.exists(AUDIT_CONF):
        return {}
    with open(AUDIT_CONF, "r", encoding="utf-8") as f:
        return json.load(f)

def cpanel_uids():
    uids = {}
    for name in os.listdir(CPANEL_USERS_DIR):
        try:
            uids[pwd.getpwnam(name).pw_uid] = name
        except KeyError:
            continue
    return uids

def note_new(state, key, items, now):
    first = key not in state
    old = state.get(key, {})
    state[key] = {item: old.get(item, 0 if first else now) for item in items}
    return sorted(item for item, ts in state[key].items() if ts and now - ts < NEW_WINDOW)

def list_procs(uids):
    procs = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            uid = os.stat(f"/proc/{pid}").st_uid
            if uid not in uids:
                continue
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
                raw = f.read()
            fields = raw[raw.rindex(")") + 2:].split()
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read(4096).replace(b"\0", b" ").decode("utf-8", "replace").strip()
            procs.append({"pid": pid, "user": uids[uid], "start": fields[19], "ticks": int(fields[11]) + int(fields[12]),
                          "exe": os.readlink(f"/proc/{pid}/exe"), "cmd": cmd})
        except (OSError, ValueError, IndexError):
            continue
    return procs

def judge_procs(procs, state, now, hz, patterns):
    old = state.get("procs", {})
    fresh = {}
    found = []
    for p in procs:
        key = f"{p['pid']}:{p['start']}"
        since = 0
        if key in old:
            ticks, ts, since = old[key]
            share = (p["ticks"] - ticks) / hz / max(now - ts, 1)
            since = (since or ts) if share >= CPU_SHARE else 0
        fresh[key] = [p["ticks"], now, since]
        if since and now - since >= CPU_SECONDS:
            found.append((p, "high_cpu"))
        if p["exe"].endswith(" (deleted)") and not p["exe"].startswith(SYSTEM_PREFIXES):
            found.append((p, "deleted_file"))
        if any(rx.search(p["exe"]) or rx.search(p["cmd"]) for rx in patterns):
            found.append((p, "pattern"))
    state["procs"] = fresh
    return found

def add_counts(lines, name, text, pairs, label):
    add_header(lines, name, "gauge", text)
    counts = {}
    for item in pairs:
        counts[item] = counts.get(item, 0) + 1
    for item, num in sorted(counts.items()):
        add_metric(lines, name, num, dict(zip(label, item)))

def audit_procs(lines, state, conf, report):
    patterns = [re.compile(p) for p in conf.get("process_patterns", [])]
    procs = list_procs(cpanel_uids())
    found = judge_procs(procs, state, time.time(), os.sysconf("SC_CLK_TCK"), patterns)
    found += [(p, "suspended_account") for p in procs if os.path.exists(os.path.join(SUSPENDED_DIR, p["user"]))]
    add_counts(lines, "cpanel_audit_processes", "Account programs worth a look", [(p["user"], why) for p, why in found], ("user", "reason"))
    for p, why in found:
        report.append(f"process {why}: user={p['user']} pid={p['pid']} exe={ascii(p['exe'])}")

def parse_listeners(text, uids):
    found = set()
    for row in text.splitlines()[1:]:
        cols = row.split()
        if len(cols) > 7 and cols[3] == "0A" and cols[7].isdigit() and int(cols[7]) in uids:
            found.add(f"{uids[int(cols[7])]}:{int(cols[1].rsplit(':', 1)[1], 16)}")
    return found

def audit_ports(lines, state, conf, report):
    uids = cpanel_uids()
    items = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        items |= parse_listeners(read_text(path) or "", uids)
    # Count only ports also open on the run before: FTP transfers open one for a moment
    before = set(state.get("ports_open", items))
    state["ports_open"] = sorted(items)
    items &= before
    new = note_new(state, "ports", items, time.time())
    add_header(lines, "cpanel_audit_listeners", "gauge", "Ports opened by cPanel accounts")
    add_metric(lines, "cpanel_audit_listeners", len(items))
    add_counts(lines, "cpanel_audit_new_listeners", "Ports first opened by an account in the last 24 hours", [(i.split(":")[0],) for i in new], ("user",))
    report.extend(f"new port: {i}" for i in new)

def audit_cron(lines, state, conf, report):
    patterns = [re.compile(p) for p in conf.get("cron_patterns", [])]
    items = {}
    matched = []
    for folder in ("/var/spool/cron", "/etc/cron.d"):
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
            path = os.path.join(folder, name)
            if not stat.S_ISREG(os.lstat(path).st_mode):
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                rows = f.read().splitlines()
            owner = name if folder == "/var/spool/cron" else "system"
            for num, row in enumerate(rows, 1):
                row = row.strip()
                if not row or row.startswith("#"):
                    continue
                items[path + ":" + hashlib.sha256(row.encode("utf-8")).hexdigest()[:16]] = (owner, path, num)
                if any(rx.search(row) for rx in patterns):
                    matched.append((owner, path, num))
    new = [items[k] for k in note_new(state, "cron", items, time.time())]
    add_counts(lines, "cpanel_audit_new_cron_lines", "Cron lines added in the last 24 hours", [(i[0],) for i in new], ("user",))
    add_counts(lines, "cpanel_audit_cron_matches", "Cron lines that match the local pattern list", [(i[0],) for i in matched], ("user",))
    report.extend(f"new cron line: {p} line {n}" for _, p, n in new)
    report.extend(f"cron pattern match: {p} line {n}" for _, p, n in matched)

def audit_root(lines, state, conf, report):
    groups = [r.split(":") for r in (read_text("/etc/group") or "").splitlines()]
    folder = "/etc/sudoers.d"
    items = {
        "uid0_users": [e.pw_name for e in pwd.getpwall() if e.pw_uid == 0],
        "wheel_members": [u for g in groups if len(g) > 3 and g[0] == "wheel" for u in g[3].split(",") if u],
        "sudo_files": [n + (read_text(os.path.join(folder, n)) or "") for n in sorted(os.listdir(folder))] if os.path.isdir(folder) else [],
        "root_ssh_keys": [r for r in (read_text("/root/.ssh/authorized_keys") or "").splitlines() if r.strip() and not r.startswith("#")],
        "preload_lines": (read_text("/etc/ld.so.preload") or "").split(),
    }
    now = time.time()
    add_header(lines, "cpanel_audit_root_items", "gauge", "Things that give root rights, by kind")
    for kind, vals in items.items():
        add_metric(lines, "cpanel_audit_root_items", len(vals), {"kind": kind})
    seen = state.setdefault("root", {})
    add_header(lines, "cpanel_audit_root_changed", "gauge", "1 if this kind changed in the last 24 hours")
    for kind, vals in items.items():
        digest = hashlib.sha256("\n".join(sorted(vals)).encode("utf-8")).hexdigest()
        old = seen.get(kind)
        if not old:
            seen[kind] = [digest, 0]
        elif old[0] != digest:
            seen[kind] = [digest, now]
        changed = 1 if seen[kind][1] and now - seen[kind][1] < NEW_WINDOW else 0
        add_metric(lines, "cpanel_audit_root_changed", changed, {"kind": kind})
        if changed:
            report.append(f"root rights changed: {kind}")

def audit_logins(lines, state, conf, report):
    allow = [ipaddress.ip_network(n) for n in conf.get("root_login_allow", [])]
    entry = state.setdefault("secure_log", {})
    now = time.time()
    hits = [h for h in state.get("root_logins", []) if now - h[0] < NEW_WINDOW]
    for row in read_new_lines("/var/log/secure", entry):
        m = re.search(r"sshd\[\d+\]: Accepted \S+ for root from (\S+) port", row)
        if not m:
            continue
        try:
            addr = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if not any(addr in net for net in allow):
            hits.append([now, str(addr)])
    state["root_logins"] = hits[-1000:]
    add_header(lines, "cpanel_audit_login_list_ready", "gauge", "1 if the server has a list of known root login addresses")
    add_metric(lines, "cpanel_audit_login_list_ready", 1 if allow else 0)
    add_header(lines, "cpanel_audit_unknown_root_logins", "gauge", "Root SSH logins in the last 24 hours from an address not on the list")
    add_metric(lines, "cpanel_audit_unknown_root_logins", len(hits))
    report.extend(f"root login not on the list: {a}" for a in sorted({h[1] for h in hits}))

def ask_port(port, message):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            sock.settimeout(3)
            sock.sendall(message)
            return sock.recv(64)
    except OSError:
        return b""

def audit_services(lines, state, conf, report):
    checks = (("redis", 6379, b"PING\r\n", b"+PONG"), ("memcached", 11211, b"version\r\n", b"VERSION"))
    add_header(lines, "cpanel_audit_open_service", "gauge", "1 if a shared service answers any account without a password")
    for name, port, message, good in checks:
        is_open = 1 if ask_port(port, message).startswith(good) else 0
        add_metric(lines, "cpanel_audit_open_service", is_open, {"service": name})
        if is_open:
            report.append(f"open without a password: {name} on port {port}")

def audit_protection(lines, state, conf, report):
    result = {}
    csf = read_text("/etc/csf/csf.conf")
    if csf:
        testing = re.search(r'^TESTING\s*=\s*"(\d+)"', csf, re.M)
        block = re.search(r'^SMTP_BLOCK\s*=\s*"(\d+)"', csf, re.M)
        result["csf"] = 0 if os.path.exists("/etc/csf/csf.disable") or not testing or testing.group(1) != "0" else 1
        result["smtp_block"] = 1 if block and block.group(1) == "1" else 0
    modsec = re.findall(r'^\s*SecRuleEngine\s+"?(\w+)"?', read_text("/etc/apache2/conf.d/modsec/modsec2.cpanel.conf") or "", re.M)
    if modsec:
        result["modsecurity"] = 1 if modsec[-1].lower() == "on" else 0
    add_header(lines, "cpanel_audit_protection_on", "gauge", "1 if this protection is switched on")
    for name, val in sorted(result.items()):
        add_metric(lines, "cpanel_audit_protection_on", val, {"name": name})
        if not val:
            report.append(f"protection off: {name}")

def run_any(cmd, timeout, good=(0,)):
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
    if res.returncode not in good:
        raise RuntimeError(f"{cmd[0]} rc={res.returncode}: {res.stderr.strip()[:200]}")
    return res.stdout

def audit_versions(lines, state, conf, report):
    entry = state.get("versions") or {}
    if is_due(entry, PACKAGE_INTERVAL):
        found = []
        for row in run_cmd(["rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"], timeout=60).splitlines():
            name, _, version = row.partition("\t")
            if PACKAGE_RE.match(name):
                found.append([name, version])
        for name, path in (("cpanel", "/usr/local/cpanel/version"), ("litespeed", "/usr/local/lsws/VERSION"), ("csf", "/etc/csf/version.txt")):
            version = (read_text(path) or "").strip()
            if version:
                found.append([name, version.split()[0]])
        found.append(["kernel running", os.uname().release])
        entry = {"ts": time.time(), "data": sorted(set(map(tuple, found)))}
        state["versions"] = entry
    add_header(lines, "cpanel_software_version_info", "gauge", "Installed software, version in the label")
    for name, version in entry["data"]:
        add_metric(lines, "cpanel_software_version_info", 1, {"name": name, "version": version})

def audit_updates(lines, state, conf, report):
    entry = state.get("updates") or {}
    if is_due(entry, PACKAGE_INTERVAL if "all" in entry else UPDATES_RETRY):
        state["updates"] = {"ts": time.time()}
        # CentOS 7 has only yum, and no list of security updates: that number stays unknown there, never 0
        tool = "yum" if shutil.which("yum") and not shutil.which("dnf") else "dnf"
        base = [tool, "-q", "-C"]
        try:
            listed = run_any(base + ["check-update"], 180, (0, 100))
        except RuntimeError:
            # No saved lists on this server: let it download them. Installs nothing
            base = [tool, "-q"]
            listed = run_any(base + ["check-update"], 300, (0, 100))
        listed = listed.split("Obsoleting Packages")[0]
        waiting = [r for r in listed.splitlines() if re.match(r"^\S+\.(?:x86_64|noarch|i686)\s+\S+\s+\S+", r)]
        entry = {"ts": time.time(), "all": len(waiting)}
        if tool == "dnf":
            rows = run_any(base + ["updateinfo", "list", "--security"], 180).splitlines()
            entry["security"] = len({r.split()[-1] for r in rows if len(r.split()) >= 3})
        state["updates"] = entry
    if "all" not in entry:
        raise RuntimeError("the last update check failed, next try within an hour")
    add_header(lines, "cpanel_updates_waiting", "gauge", "Package updates waiting, from the server's own saved lists")
    add_metric(lines, "cpanel_updates_waiting", entry["all"], {"kind": "all"})
    if "security" in entry:
        add_metric(lines, "cpanel_updates_waiting", entry["security"], {"kind": "security"})

def read_user_file(path, cap=262144):
    # Files in client folders: no links, no pipes, limited size
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return ""
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        return f.read(cap).decode("utf-8", "replace")

def file_size(path):
    try:
        st = os.lstat(path)
        return st.st_size if stat.S_ISREG(st.st_mode) else None
    except OSError:
        return None

def load_sites():
    # /etc/userdatadomains, "domain: user==owner==type==main domain==folder==...", one entry per folder
    sites = {}
    for row in read_text("/etc/userdatadomains").splitlines():
        parts = row.partition(": ")[2].split("==")
        if len(parts) > 4 and parts[4].startswith("/") and not os.path.exists(os.path.join(SUSPENDED_DIR, parts[0])):
            php = re.search(r"\b(?:ea|alt)-php\d+", row)
            sites[parts[4]] = (parts[0], php.group(0) if php else "")
    return [(user, folder, php) for folder, (user, php) in sorted(sites.items())]

def wp_release_states():
    with urllib.request.urlopen("https://api.wordpress.org/core/stable-check/1.0/", timeout=20) as res:
        return json.loads(res.read(1048576).decode("utf-8"))

def next_is_vulnerable(version):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
    if not m:
        return False
    major, minor, patch = map(int, m.groups())
    fixed = {(15, 0): 5, (15, 1): 9, (15, 2): 6, (15, 3): 6, (15, 4): 8, (15, 5): 7, (16, 0): 7}
    return patch < fixed.get((major, minor), 0)

def wp_admin_ids(installs):
    # Names come from client files: only plain letters, digits and _ ever reach the query
    sql = []
    for num, (_, db, prefix) in enumerate(installs):
        if re.match(r"^[A-Za-z0-9_]+$", db) and re.match(r"^[A-Za-z0-9_]+$", prefix):
            sql.append(f"SELECT {num}, user_id FROM `{db}`.`{prefix}usermeta` WHERE meta_key='{prefix}capabilities' "
                       "AND meta_value LIKE '%\"administrator\"%';")
    bin_path = shutil.which("mysql") or shutil.which("mariadb")
    if not sql or not bin_path:
        return {}
    res = subprocess.run([bin_path, "-N", "-B", "-f"], input="\n".join(sql), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         universal_newlines=True, timeout=180)
    found = {}
    for row in res.stdout.splitlines():
        num, _, uid = row.partition("\t")
        if num.isdigit() and uid.isdigit():
            user, db, prefix = installs[int(num)]
            found.setdefault(f"{user}|{db}.{prefix}", set()).add(uid)
    return found

def remember_admins(old, found, now):
    # A site that gave no answer keeps its old list, so a short database fault does not make every admin "new"
    result = {k: v for k, v in old.items() if k.rsplit("|", 1)[0] not in found}
    known = {k.rsplit("|", 1)[0] for k in old}
    for site, uids in found.items():
        for uid in uids:
            key = f"{site}|{uid}"
            result[key] = old.get(key, now if site in known else 0)
    return result

def scan_sites(state):
    sites = load_sites()
    try:
        releases = wp_release_states()
    except (OSError, ValueError):
        releases = {}
    data = {"wp": {}, "insecure": [], "next": [], "empty": [], "php": {}}
    installs = []
    for user, folder, php in sites:
        if php:
            data["php"][php] = data["php"].get(php, 0) + 1
        if file_size(os.path.join(folder, "index.php")) == 0 and not any(
                file_size(os.path.join(folder, n)) for n in ("index.html", "index.htm")):
            data["empty"].append([user, folder])
        m = re.search(r"^\s*\$wp_version\s*=\s*['\"]([0-9][\w.\-]*)['\"]", read_user_file(os.path.join(folder, "wp-includes/version.php")), re.M)
        if not m:
            continue
        kind = releases.get(m.group(1), "unknown")
        kind = kind if kind in ("latest", "outdated", "insecure") else "unknown"
        data["wp"][kind] = data["wp"].get(kind, 0) + 1
        if kind == "insecure":
            data["insecure"].append([user, folder, m.group(1)])
        conf = read_user_file(os.path.join(folder, "wp-config.php"))
        db = re.search(r"^\s*define\(\s*['\"]DB_NAME['\"]\s*,\s*['\"]([^'\"]+)['\"]", conf, re.M)
        prefix = re.search(r"^\s*\$table_prefix\s*=\s*['\"]([^'\"]+)['\"]", conf, re.M)
        if db and prefix:
            installs.append((user, db.group(1), prefix.group(1)))
    for user in sorted({s[0] for s in sites}):
        for path in glob.glob(f"/home/{glob.escape(user)}/*/node_modules/next/package.json"):
            m = re.search(r'"version"\s*:\s*"([^"]+)"', read_user_file(path))
            if m and next_is_vulnerable(m.group(1)):
                data["next"].append([user, path, m.group(1)])
    state["wp_admins"] = remember_admins(state.get("wp_admins", {}), wp_admin_ids(installs), time.time())
    return data

def audit_sites(lines, state, conf, report):
    entry = state.get("sites") or {}
    if is_due(entry, SITES_INTERVAL):
        state["sites"] = {"ts": time.time()}
        entry = {"ts": time.time(), "data": scan_sites(state)}
        state["sites"] = entry
    if "data" not in entry:
        raise RuntimeError("the last website check failed, next try within an hour")
    data = entry["data"]
    now = time.time()
    new = sorted(k for k, ts in state.get("wp_admins", {}).items() if ts and now - ts < NEW_WINDOW)
    add_header(lines, "cpanel_audit_wordpress_sites", "gauge", "WordPress sites by release state, from wordpress.org's list")
    for kind in ("latest", "outdated", "insecure", "unknown"):
        add_metric(lines, "cpanel_audit_wordpress_sites", data["wp"].get(kind, 0), {"state": kind})
    add_counts(lines, "cpanel_audit_wordpress_insecure", "WordPress sites on a version marked insecure", [(r[0],) for r in data["insecure"]], ("user",))
    add_counts(lines, "cpanel_audit_new_wordpress_admins", "WordPress administrators added in the last 24 hours", [(k.split("|")[0],) for k in new], ("user",))
    add_counts(lines, "cpanel_audit_nextjs_vulnerable", "Next.js apps open to CVE-2025-55182", [(r[0],) for r in data["next"]], ("user",))
    add_counts(lines, "cpanel_audit_empty_home_pages", "Sites whose index.php is empty", [(r[0],) for r in data["empty"]], ("user",))
    add_counts(lines, "cpanel_audit_php_sites", "Sites per PHP version", [(v,) for v, n in data["php"].items() for _ in range(n)], ("version",))
    report.extend(f"insecure WordPress {ascii(v)}: {ascii(p)}" for _, p, v in data["insecure"])
    report.extend(f"new WordPress administrator: account|database|user ID {k}" for k in new)
    report.extend(f"Next.js {ascii(v)} open to CVE-2025-55182: {ascii(p)}" for _, p, v in data["next"])
    report.extend(f"empty home page: {ascii(p)}" for _, p in data["empty"])

def audit_access(lines, state, conf, report):
    ftp = set()
    for name in os.listdir(FTP_DIR) if os.path.isdir(FTP_DIR) else []:
        for row in read_user_file(os.path.join(FTP_DIR, name)).splitlines():
            login = row.split(":", 1)[0].strip()
            if login and login not in (name, name + "_logs"):
                ftp.add(f"{name}:{login}")
    tokens = set()
    for name in os.listdir(TOKEN_DIR) if os.path.isdir(TOKEN_DIR) else []:
        if name.endswith(".json"):
            found = load_state(os.path.join(TOKEN_DIR, name)).get("tokens") or {}
            tokens |= {f"{name[:-5]}:{hashlib.sha256(str(t).encode('utf-8')).hexdigest()[:16]}" for t in found}
    now = time.time()
    for kind, items, text in (("ftp_users", ftp, "FTP users"), ("api_tokens", tokens, "cPanel API tokens")):
        new = note_new(state, kind, items, now)
        add_counts(lines, f"cpanel_audit_new_{kind}", f"{text} added in the last 24 hours", [(i.split(":")[0],) for i in new], ("user",))
        report.extend(f"new in {kind}: {ascii(i)}" for i in new)

def license_checks():
    result = {}
    for name, cmd in (("CloudLinux", ["cldetect", "--check-license"]), ("KernelCare", ["kcarectl", "--license-info"]),
                      ("Imunify", ["imunify360-agent", "rstatus"])):
        bin_path = shutil.which(cmd[0]) or shutil.which(cmd[0], path="/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin")
        if not bin_path:
            continue
        try:
            res = subprocess.run([bin_path] + cmd[1:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            continue
        text = res.stdout.lower()
        good = res.returncode == 0
        if name == "KernelCare":
            good = "license" in text and "no valid" not in text and "not found" not in text and "expired" not in text
        elif name == "CloudLinux":
            good = good and "ok" in text.split()
        result[name] = 1 if good else 0
    return result

def collect_licenses(lines):
    data = load_json_cache("licenses", PACKAGE_INTERVAL)
    if data is None:
        data = license_checks()
        save_json_cache("licenses", data)
    add_header(lines, "cpanel_license_ok", "gauge", "1 if the license check passed, 0 if it did not")
    for name, val in sorted(data.items()):
        add_metric(lines, "cpanel_license_ok", val, {"name": name})

def collect_big_logs(lines):
    data = load_json_cache("big_logs", PACKAGE_INTERVAL)
    if data is None:
        found = {}
        for user, folder, _ in load_sites():
            paths = [os.path.join(folder, "error_log"), os.path.join(folder, "wp-content/debug.log")]
            for path in paths + glob.glob(f"/home/{glob.escape(user)}/logs/*.log"):
                size = file_size(path) or 0
                if size >= BIG_LOG_BYTES:
                    found[(user, os.path.basename(path))] = max(size, found.get((user, os.path.basename(path)), 0))
        data = sorted(([size, user, name] for (user, name), size in found.items()), reverse=True)[:BIG_LOG_CAP]
        save_json_cache("big_logs", data)
    add_header(lines, "cpanel_big_log_bytes", "gauge", "Log files over 1 GB in client accounts")
    for size, user, name in data:
        add_metric(lines, "cpanel_big_log_bytes", size, {"user": user, "file": name})

AUDIT_TASKS = (
    ("sites", audit_sites), ("access", audit_access),
    ("processes", audit_procs), ("ports", audit_ports), ("cron", audit_cron), ("root", audit_root),
    ("logins", audit_logins), ("services", audit_services), ("protection", audit_protection),
    ("versions", audit_versions), ("updates", audit_updates),
)

def write_private(path, lines):
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)

def run_audit():
    started = time.monotonic()
    os.makedirs(OUT_DIR, exist_ok=True)
    os.makedirs(STATE_DIR, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    os.umask(0o077)
    with open(os.path.join(STATE_DIR, "audit.lock"), "w") as lf:
        try:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        state_path = os.path.join(STATE_DIR, "audit_state.json")
        state = load_state(state_path)
        lines, report, errors, conf = [], [], {}, {}
        try:
            conf = audit_conf()
            errors["audit_conf"] = 0
        except (OSError, ValueError) as exc:
            errors["audit_conf"] = 1
            report.append(f"cannot read {AUDIT_CONF}: {exc}")
        for mod, fn in AUDIT_TASKS:
            part = []
            try:
                fn(part, state, conf, report)
                lines.extend(part)
                errors["audit_" + mod] = 0
            except Exception as exc:
                errors["audit_" + mod] = 1
                report.append(f"check failed: {mod}: {exc}")
        save_state(state_path, state)
        locked = metrics_locked()
        values = [l for l in lines if not l.startswith("# ")]
        write_private(AUDIT_REPORT, [time.strftime("%Y-%m-%d %H:%M:%S %z"), f"metrics page is closed to client accounts: {'yes' if locked else 'no'}"] + report + [""] + values)
        out = lines if locked else []
        add_header(out, "cpanel_audit_published", "gauge", "1 if security metrics are published, 0 while client accounts can open the metrics page")
        add_metric(out, "cpanel_audit_published", 1 if locked else 0)
        if locked:
            add_header(out, "cpanel_collector_error", "gauge", "1 if collector module failed on last run")
            for mod, code in sorted(errors.items()):
                add_metric(out, "cpanel_collector_error", code, {"module": mod})
        add_run_info(out, "audit", started)
        write_private(os.path.join(OUT_DIR, "cpanel_audit.prom"), out)
    return 0

def run_mode(mode):
    started = time.monotonic()
    os.makedirs(OUT_DIR, exist_ok=True)
    os.makedirs(STATE_DIR, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    lock_path = os.path.join(STATE_DIR, f"{mode}.lock")
    with open(lock_path, "w") as lf:
        try:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        lines = []
        errors = {}
        state_path = os.path.join(STATE_DIR, f"{mode}_state.json")
        state = load_state(state_path) if mode == "fast" else {}
        if mode == "fast":
            tasks = (
                ("exim_queue", lambda: collect_exim_queue(lines)),
                ("exim_log", lambda: collect_exim_log(lines, state)),
                ("litespeed", lambda: collect_litespeed(lines)),
                ("php_workers", lambda: collect_php_workers(lines)),
                ("csf_lfd", lambda: collect_csf_lfd(lines, state)),
            )
            out_file = os.path.join(OUT_DIR, "cpanel_fast.prom")
        elif mode == "slow":
            tasks = (
                ("lve", lambda: collect_lve(lines)),
                ("imunify360", lambda: collect_imunify360(lines)),
                ("quotas", lambda: collect_quotas(lines)),
                ("system_mail", lambda: collect_system_mail(lines)),
                ("mailboxes", lambda: collect_mailboxes(lines)),
                ("rbl", lambda: collect_rbl(lines)),
            )
            out_file = os.path.join(OUT_DIR, "cpanel_slow.prom")
        elif mode == "health":
            tasks = (
                ("mysql", lambda: collect_mysql(lines)),
                ("backups", lambda: collect_backups(lines)),
                ("tls", lambda: collect_tls(lines)),
                ("licenses", lambda: collect_licenses(lines)),
                ("big_logs", lambda: collect_big_logs(lines)),
            )
            out_file = os.path.join(OUT_DIR, "cpanel_health.prom")
        else:
            print(f"usage: {sys.argv[0]} fast|slow|health|audit|rbl", file=sys.stderr)
            return 2
        for mod, fn in tasks:
            try:
                fn()
                errors[mod] = 0
            except Exception as exc:
                errors[mod] = 1
                print(f"[{mode}:{mod}] {exc}", file=sys.stderr)
        add_header(lines, "cpanel_collector_error", "gauge", "1 if collector module failed on last run")
        for mod, code in sorted(errors.items()):
            add_metric(lines, "cpanel_collector_error", code, {"module": mod})
        add_run_info(lines, mode, started)
        if mode == "fast":
            save_state(state_path, state)
        write_prom(out_file, lines)
    return 0

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if "cron" in sys.argv[2:]:
        time.sleep(start_delay(socket.gethostname()))
    if mode == "rbl":
        sys.exit(run_rbl_now())
    if mode == "audit":
        sys.exit(run_audit())
    sys.exit(run_mode(mode))
PYEOF

chmod 700 /usr/local/sbin/cpanel_prom_metrics.py
/usr/bin/python3 -m py_compile /usr/local/sbin/cpanel_prom_metrics.py && echo "script compiles OK"

cat <<'EOF' > /etc/cron.d/cpanel_prom_metrics
* * * * * root /usr/bin/python3 /usr/local/sbin/cpanel_prom_metrics.py fast >/dev/null 2>&1
*/5 * * * * root /usr/bin/python3 /usr/local/sbin/cpanel_prom_metrics.py slow cron >/dev/null 2>&1
2-59/5 * * * * root nice -n 10 ionice -c 3 /usr/bin/python3 /usr/local/sbin/cpanel_prom_metrics.py health cron >/dev/null 2>&1
3-59/5 * * * * root nice -n 10 ionice -c 3 /usr/bin/python3 /usr/local/sbin/cpanel_prom_metrics.py audit cron >/dev/null 2>&1
EOF
chmod 644 /etc/cron.d/cpanel_prom_metrics

/usr/bin/python3 /usr/local/sbin/cpanel_prom_metrics.py fast
/usr/bin/python3 /usr/local/sbin/cpanel_prom_metrics.py slow
/usr/bin/python3 /usr/local/sbin/cpanel_prom_metrics.py health
/usr/bin/python3 /usr/local/sbin/cpanel_prom_metrics.py audit

echo "===== $(hostname) ====="
systemctl is-active node_exporter
curl -s http://127.0.0.1:9100/metrics | grep -E "^(node_textfile_scrape_error|cpanel_collector_error|cpanel_imunify360_|cpanel_lfd_blocks_total|cpanel_php_workers_total|cpanel_rbl_|cpanel_mysql_|cpanel_backup_|cpanel_tls_certificates|cpanel_audit_published|cpanel_collector_duration_seconds)"
curl -s http://127.0.0.1:9100/metrics | grep -c "^node_systemd_unit_state"
grep -E "^TCP_IN" /etc/csf/csf.conf | grep -o "9100" && echo "WARNING: 9100 is open to everyone in CSF TCP_IN"