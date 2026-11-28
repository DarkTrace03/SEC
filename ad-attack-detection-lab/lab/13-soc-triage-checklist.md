# SOC triage checklist

### Tier 1

- Xác định event, user, source IP, destination, thời gian và DC ghi log.
- Kiểm tra account/host có thuộc baseline không.
- Kiểm tra có correlation 4769 → 4624/4672 → Sysmon 10/4662 không.
- Không đóng alert chỉ vì RC4 hoặc 4769 volume cao.
- Escalate ngay nếu thấy replication GUID từ workstation/Kali, LSASS access không rõ nguồn, hoặc nhiều tín hiệu trong 15 phút.

### Tier 2

- Xác minh log completeness và clock skew giữa DC/WS01/Splunk.
- Xác định process/parent/command line và chữ ký số.
- Rà soát SPN, quyền service account, DS-Replication rights và host mới.
- Cô lập endpoint nếu có credential dumping; xem xét reset credential.
- Nếu có DCSync/Golden Ticket: kích hoạt playbook domain compromise và quy trình reset KRBTGT hai lần.
