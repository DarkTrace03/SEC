# Mapping ATT&CK và event

| Kỹ thuật | ATT&CK | Event/telemetry | Phase |
|---|---|---|---|
| Domain Enumeration | T1087.002 | LDAP query, 4768/4769 | 5 |
| Kerberoasting | T1558.003 | 4769, SPN, RC4/AES | 6 |
| **Remote Services (psexec)** | T1021.002 | 5145, 4624 type 3, 4672 | 7 |
| **LSASS Dump (procdump)** | T1003.001 | Sysmon 1/10/11, 5145 | 8 |
| **DCSync (secretsdump)** | T1003.006 | 4662 + replication GUID | 9 |
| Pass the Hash | T1550.002 | 4624 NTLM type 3, 4776 | 10 |
| Pass the Ticket | T1550.003 | 4768/4769/4624 correlation | 10 |
| **Golden Ticket** | T1558.001 | 4768 **không kèm** 4769, lifetime, src_ip | 11 |

---
### Nguồn tham khảo nên liên kết 

- Microsoft Learn: Windows Security auditing và Event ID 4768/4769/4662.
- Microsoft Sysinternals: Sysmon Event ID 1/10/11.
- MITRE ATT&CK: T1558.003, T1003.001, T1003.006, T1550.002/.003.
- Splunk Security Content: Kerberos RC4, DCSync và LSASS hunting.
