---
title: Active Directory Attack & Detection Lab
tags: [Active-Directory, Kerberos, Kerberoasting, DCSync, Golden-Ticket, Splunk, Threat-Hunting, Blue-Team]
tools: [Windows Server 2019, Kali Linux, Nmap, Impacket, hashcat, Sysmon, Splunk]
role: Blue Team / Detection Engineering
---

# Active Directory Attack & Detection Lab
> Tham khảo: https://www.thehacker.recipes/

**Kerberoasting → Credential Access → DCSync → Golden Ticket**

---

## 1. Mục tiêu và attack chain

```text
Baseline → Logging → Recon → Kerberoasting → Service-account access
         → LSASS/credential access → DCSync → KRBTGT exposure → Golden Ticket
```


---


## 2. Kiến trúc lab

| Máy | IP | Vai trò |
|---|---:|---|
| DC01 | `10.10.10.134` | AD DS, DNS, KDC, Security log |
| WS01 | `10.10.10.132` | Domain workstation, Sysmon, endpoint bị mô phỏng compromise |
| Kali | `10.10.10.136` | Máy mô phỏng attacker; không cần join domain |

Domain: `lab.local` · NetBIOS: `LAB` · Network: `10.10.10.0/24`

Xác minh domain (chạy trên DC01 hoặc máy đã join):

```cmd
nltest /dsgetdc:lab.local
```

```text
Kali (10.10.10.136) ─── WS01 (10.10.10.132)
          └──────────── DC01 (10.10.10.134)
```
