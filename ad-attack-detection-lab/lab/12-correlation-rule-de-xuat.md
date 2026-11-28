# Correlation rule đề xuất

```text
4769 burst/RC4
   + service account login trên host mới (4624)
   + privileged logon (4672)
   + LSASS access (Sysmon 10)
   + replication access (4662)
   + anomalous Kerberos use
→ một incident có mức độ tăng dần
```

Ví dụ SPL theo điểm rủi ro:

```spl
index=wineventlog OR index=sysmon
| eval signal=case(
    EventCode=4769 AND Ticket_Encryption_Type="0x17", "kerberos_rc4",
    EventCode=4624 AND Logon_Type=3 AND Authentication_Package_Name="NTLM", "ntlm_network",
    EventCode=4672, "special_privilege",
    EventCode=4662 AND Properties="*1131f6a*", "replication",
    EventCode=10 AND TargetImage="*\\lsass.exe", "lsass_access",
    true(), null())
| search signal=*
| stats values(signal) as signals dc(signal) as signal_count values(src_ip) as sources
  by host, user, bin(_time,15m)
| eval severity=case(signal_count>=4,"critical",signal_count=3,"high",signal_count=2,"medium",true(),"low")
```
