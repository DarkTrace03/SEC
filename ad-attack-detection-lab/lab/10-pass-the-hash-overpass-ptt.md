# Pass-the-Hash / Overpass / Pass-the-Ticket

Hunting PtH:

```spl
index=main EventCode=4624 Logon_Type=3
Authentication_Package_Name="NTLM" Logon_Process_Name="NtLmSsp"
| stats count by TargetUserName, SubjectUserSid, src_ip, dest
```

Hunting Overpass:

```spl
index=main EventCode=4768 Ticket_Encryption_Type=0x17
| stats count by TargetUserName, IpAddress
```

Hunting ticket sequence:

```spl
index=main (EventCode=4768 OR EventCode=4769 OR EventCode=4624)
| transaction TargetUserName maxspan=10m
| search EventCode=4769 NOT EventCode=4768
```

### False positive và tuning

- NTLM có thể hợp lệ với legacy app, NAS, workgroup device, printer và service không hỗ trợ Kerberos.
- RC4 4768 có thể do legacy encryption/trust.
- “4769 không thấy 4768” có thể do log loss, clock skew, DC khác, hoặc ticket cache hợp lệ; không kết luận Golden/Silver Ticket chỉ từ thiếu event.

Tuning bằng asset inventory, log completeness, DC correlation, source/destination pair và maintenance window. Chỉ nâng cao severity khi có nhiều tín hiệu: NTLM từ host mới + privileged account + SMB/WMI process + 4672.
