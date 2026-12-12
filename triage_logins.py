import csv
import re
from collections import defaultdict

failures_by_ip = defaultdict(int)
success_by_ip = defaultdict(int)
users_by_ip = defaultdict(set)

ssh_fail_re = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
ssh_ok_re = re.compile(r"Accepted \S+ for (\S+) from (\d+\.\d+\.\d+\.\d+)")

with open("sample_auth.log", "r", encoding="utf-8") as f:
    for line in f:
        m_fail = ssh_fail_re.search(line)
        if m_fail:
            user, ip = m_fail.group(1), m_fail.group(2)
            failures_by_ip[ip] += 1
            users_by_ip[ip].add(user)
            continue

        m_ok = ssh_ok_re.search(line)
        if m_ok:
            user, ip = m_ok.group(1), m_ok.group(2)
            success_by_ip[ip] += 1
            users_by_ip[ip].add(user)

with open("sample_win_events.csv", "r", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for row in reader:
        ip = row["SourceIP"].strip()
        user = row["TargetUserName"].strip()
        event_id = row["EventID"].strip()
        users_by_ip[ip].add(user)
        if event_id == "4625":
            failures_by_ip[ip] += 1
        elif event_id == "4624":
            success_by_ip[ip] += 1

all_ips = sorted(set(failures_by_ip) | set(success_by_ip))

print("=== AUTHENTICATION TRIAGE SUMMARY ===")
print(f"{'Source IP':<16} {'Failed':<8} {'Success':<9} {'Triage Status':<24} {'Targeted Accounts'}")
print("-" * 92)

for ip in all_ips:
    fail_cnt = failures_by_ip[ip]
    ok_cnt = success_by_ip[ip]
    accts = ", ".join(sorted(users_by_ip[ip]))
    if fail_cnt >= 5:
        status = "HIGH - Brute-Force Burst"
    elif fail_cnt > 0:
        status = "MEDIUM - Failed Logons"
    else:
        status = "LOW - Benign / Expected"
    print(f"{ip:<16} {fail_cnt:<8} {ok_cnt:<9} {status:<24} {accts}")