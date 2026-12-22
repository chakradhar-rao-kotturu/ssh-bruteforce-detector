import csv

LOG_FILE = "sample_auth.log"
THRESHOLD = 5  # failed logins needed to flag an IP

# 1. Count failed logins per IP
counts = {}
with open(LOG_FILE) as log_file:
    for line in log_file:
        if "Failed password" in line:
            words = line.split()
            # search from the end, so a username like "from" can't confuse it
            position = len(words) - 1 - words[::-1].index("from")
            ip = words[position + 1]
            counts[ip] = counts.get(ip, 0) + 1

# 2. Keep only the IPs that reach the threshold
flagged = {ip: n for ip, n in counts.items() if n >= THRESHOLD}

# 3. Export the flagged IPs to CSV
with open("flagged_ips.csv", "w", newline="") as csv_file:
    writer = csv.writer(csv_file)
    writer.writerow(["ip", "failed_logins"])
    for ip, n in flagged.items():
        writer.writerow([ip, n])

# 4. Write a summary report
summary = [
    f"Log file: {LOG_FILE}",
    f"Failed logins: {sum(counts.values())}",
    f"Unique source IPs with failures: {len(counts)}",
    f"Flagged IPs ({THRESHOLD}+ failures): {len(flagged)}",
]
for ip, n in flagged.items():
    summary.append(f"  {ip}: {n} failures")

with open("summary.txt", "w") as report:
    report.write("\n".join(summary) + "\n")

print("\n".join(summary))