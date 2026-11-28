# Phase 3 — Service-account access và lateral movement
Sau khi có hash của TGS svc_web, thực hiện hiện crack offline bằng jonandripper hoặc hashcat 
Sử dụng module 13100 của hashcat
```bash
hashcat -m 13100 -a 0 kerberoast.hash /usr/share/wordlists/rockyou.txt
```
![alt text](../images/image-6.png)

Trong lab, xác nhận `svc_web` có local admin trên WS01 rồi kiểm tra đăng nhập từ nguồn đã định:

![alt text](../images/image-7.png)

![alt text](../images/image-8.png)

![alt text](../images/image-9.png)

Trên WS01, truy vấn các log liên quan:

```powershell
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4648,4672,4776} -MaxEvents 100 |
  Select-Object TimeCreated,Id,Message
```

### Detection

```spl
index=wineventlog EventCode=4624 Logon_Type=3
| stats count values(src_ip) as source_ips by TargetUserName, dest, Authentication_Package_Name
```
![alt text](../images/image-10.png)
```spl
index=wineventlog EventCode=4672
| search TargetUserName IN ("svc_web","admin01")
| stats count by TargetUserName, src_ip, dest
```

![alt text](../images/image-11.png)

### False positive và tuning

- `4624 Logon_Type=3` là bình thường cho SMB, service, scheduled task và management tools.
- `4672` có thể là admin vận hành hợp lệ, backup agent hoặc monitoring.
- `4648` có thể do deployment dùng explicit credential.

Tuning bằng allowlist có cấu trúc: `account + source host + destination + process + maintenance window`; không allowlist chỉ theo username. Alert khi service account đăng nhập workstation người dùng, xuất hiện ở host mới, ngoài giờ, hoặc ngay sau burst 4769.
