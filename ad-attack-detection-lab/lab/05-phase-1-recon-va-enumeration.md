# Phase 1 — Recon và enumeration

Từ Kali:

```bash
ip addr
ping -c 3 10.10.10.134
ping -c 3 10.10.10.132
nslookup lab.local 10.10.10.134
nmap -sT -p 53,88,135,139,389,445,464,636,3268,3389 10.10.10.134
nmap -sT -p 135,139,445,3389 10.10.10.132
```

```
┌──(kali㉿kali)-[~]
└─$ nmap -sT -p 53,88,135,139,389,445,464,636,3268,3389 10.10.10.134

Starting Nmap 7.99 ( https://nmap.org ) at 2026-09-22 05:35 -0400
Stats: 0:00:00 elapsed; 0 hosts completed (1 up), 1 undergoing Connect Scan
Connect Scan Timing: About 95.00% done; ETC: 05:35 (0:00:00 remaining)
Nmap scan report for 10.10.10.134
Host is up (0.0031s latency).

PORT     STATE    SERVICE
53/tcp   open     domain
88/tcp   open     kerberos-sec
135/tcp  open     msrpc
139/tcp  open     netbios-ssn
389/tcp  open     ldap
445/tcp  open     microsoft-ds
464/tcp  open     kpasswd5
636/tcp  open     ldapssl
3268/tcp open     globalcatLDAP
3389/tcp filtered ms-wbt-server
MAC Address: 00:0C:29:81:75:E2 (VMware)

Nmap done: 1 IP address (1 host up) scanned in 1.86 seconds
                                                                             
┌──(kali㉿kali)-[~]
└─$ nmap -sT -p 135,139,445,3389 10.10.10.132

Starting Nmap 7.99 ( https://nmap.org ) at 2026-09-22 05:38 -0400
Nmap scan report for 10.10.10.132
Host is up (0.0037s latency).

PORT     STATE  SERVICE
135/tcp  open   msrpc
139/tcp  open   netbios-ssn
445/tcp  open   microsoft-ds
3389/tcp open   ms-wbt-server
MAC Address: 00:0C:29:FA:2D:11 (VMware)

Nmap done: 1 IP address (1 host up) scanned in 0.62 seconds
```

LDAP query với user lab:

```bash
ldapsearch -x -H ldap://10.10.10.134 \
  -D 'user01@lab.local' -W -b 'DC=lab,DC=local' \
  '(&(objectCategory=person)(objectClass=user))' sAMAccountName

ldapsearch -x -H ldap://10.10.10.134 \
  -D 'user01@lab.local' -W -b 'DC=lab,DC=local' \
  '(&(objectClass=user)(servicePrincipalName=*))' \
  sAMAccountName servicePrincipalName
```
                                                                                         

```
┌──(kali㉿kali)-[~]
└─$ ldapsearch -x -H ldap://10.10.10.134 \     
  -D 'user01@lab.local' -W -b 'DC=lab,DC=local' \
  '(&(objectClass=user)(servicePrincipalName=*))' \
  sAMAccountName servicePrincipalName
Enter LDAP Password: 
# extended LDIF
#
# LDAPv3
# base <DC=lab,DC=local> with scope subtree
# filter: (&(objectClass=user)(servicePrincipalName=*))
# requesting: sAMAccountName servicePrincipalName 
#

# DC01, Domain Controllers, lab.local
dn: CN=DC01,OU=Domain Controllers,DC=lab,DC=local
sAMAccountName: DC01$
servicePrincipalName: Dfsr-12F9A27C-BF97-4787-9364-D31B6C55EB04/DC01.lab.local
servicePrincipalName: ldap/DC01.lab.local/ForestDnsZones.lab.local
servicePrincipalName: ldap/DC01.lab.local/DomainDnsZones.lab.local
servicePrincipalName: DNS/DC01.lab.local
servicePrincipalName: GC/DC01.lab.local/lab.local
servicePrincipalName: RestrictedKrbHost/DC01.lab.local
servicePrincipalName: RestrictedKrbHost/DC01
servicePrincipalName: RPC/fffd739e-c0d3-40b6-9039-1681c8e0056f._msdcs.lab.loca
 l
servicePrincipalName: HOST/DC01/LAB
servicePrincipalName: HOST/DC01.lab.local/LAB
servicePrincipalName: HOST/DC01
servicePrincipalName: HOST/DC01.lab.local
servicePrincipalName: HOST/DC01.lab.local/lab.local
servicePrincipalName: E3514235-4B06-11D1-AB04-00C04FC2DCD2/fffd739e-c0d3-40b6-
 9039-1681c8e0056f/lab.local
servicePrincipalName: ldap/DC01/LAB
servicePrincipalName: ldap/fffd739e-c0d3-40b6-9039-1681c8e0056f._msdcs.lab.loc
 al
servicePrincipalName: ldap/DC01.lab.local/LAB
servicePrincipalName: ldap/DC01
servicePrincipalName: ldap/DC01.lab.local
servicePrincipalName: ldap/DC01.lab.local/lab.local

# krbtgt, Users, lab.local
dn: CN=krbtgt,CN=Users,DC=lab,DC=local
sAMAccountName: krbtgt
servicePrincipalName: kadmin/changepw

# DESKTOP-N1856ET, Computers, lab.local
dn: CN=DESKTOP-N1856ET,CN=Computers,DC=lab,DC=local
sAMAccountName: DESKTOP-N1856ET$
servicePrincipalName: WSMAN/DESKTOP-N1856ET
servicePrincipalName: WSMAN/DESKTOP-N1856ET.lab.local
servicePrincipalName: RestrictedKrbHost/DESKTOP-N1856ET
servicePrincipalName: HOST/DESKTOP-N1856ET
servicePrincipalName: RestrictedKrbHost/DESKTOP-N1856ET.lab.local
servicePrincipalName: HOST/DESKTOP-N1856ET.lab.local

# WS01, Computers, lab.local
dn: CN=WS01,CN=Computers,DC=lab,DC=local
sAMAccountName: WS01$
servicePrincipalName: WSMAN/ws01.lab.local
servicePrincipalName: TERMSRV/ws01.lab.local
servicePrincipalName: RestrictedKrbHost/ws01.lab.local
servicePrincipalName: HOST/ws01.lab.local
servicePrincipalName: WSMAN/WS01
servicePrincipalName: TERMSRV/WS01
servicePrincipalName: RestrictedKrbHost/WS01
servicePrincipalName: HOST/WS01

# svc_web, LabUsers, lab.local
dn: CN=svc_web,OU=LabUsers,DC=lab,DC=local
sAMAccountName: svc_web
servicePrincipalName: HTTP/ws01.lab.local
servicePrincipalName: HTTP/web.lab.local

# search reference
ref: ldap://ForestDnsZones.lab.local/DC=ForestDnsZones,DC=lab,DC=local

# search reference
ref: ldap://DomainDnsZones.lab.local/DC=DomainDnsZones,DC=lab,DC=local

# search reference
ref: ldap://lab.local/CN=Configuration,DC=lab,DC=local

# search result
search: 2
result: 0 Success

# numResponses: 9
# numEntries: 5
# numReferences: 3

```
LDAP Enumeration: lợi dụng tài khoản user01 để kết nối LDAP của DC01, tìm trong AD tất cả các user SPN
