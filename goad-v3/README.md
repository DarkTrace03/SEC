# GOAD-v3 — Lý thuyết, cấu trúc & cơ chế xác thực của các kiểu tấn công

# Mục lục

```markdown
- 0. Tổng quan
- 1. Nền tảng danh tính & xác thực trong AD
- 2. Kerberos — xác thực, vé, PAC và delegation
- 3. NTLM — challenge-response, relay và pass-the-hash
- 4. AD authorization — DACL, ACE và chuỗi ACL
- 5. ADCS/PKI — chứng chỉ, template và ESC
- 6. Xác thực dịch vụ — SMB, RPC, MSSQL, RDP, IIS, WinRM
- 7. Credential storage — LSASS, DPAPI, SYSVOL, LAPS
- 8. GPO — cấu trúc, quyền và abuse
- 9. Ma trận tấn công → giao thức → artifact
- 10. Detection engineering — đọc event đúng cách
- 11. Tài liệu tham khảo
- 12. Phụ lục — thuật ngữ & checklist
```

# 0. Tổng quan

````markdown
```text
┌─────────────────────────────────────────────────────────────┐
│ 1. AUTHENTICATION — "Anh là ai?"                            │
│    Kerberos / NTLM / PKINIT / TLS / SQL login / RDP NLA     │
│    Bằng chứng: password, hash, ticket, certificate, token   │
├─────────────────────────────────────────────────────────────┤
│ 2. AUTHORIZATION — "Anh được làm gì?"                       │
│    Token, group SID, DACL/ACE, privilege, role, share ACL   │
├─────────────────────────────────────────────────────────────┤
│ 3. AUDIT — "Ai đã thấy?"                                    │
│    Security log, SACL, Sysmon, PowerShell, IIS, SQL, GPO    │
└─────────────────────────────────────────────────────────────┘
```
````

| Kỹ thuật | Lớp bị bẻ gãy | Bản chất |
| --- | --- | --- |
| AS-REP Roasting | Authentication | KDC trả vé TGT mã hóa bằng khóa của user, không cần pre-auth |
| Kerberoasting | Authentication | Service ticket mã hóa bằng khóa của service account |
| Pass-the-Hash | Authentication | Dùng NT hash thay password |
| ACL chain | Authorization | Ghi DACL/owner/membership để mở quyền |
| AdminSDHolder | Authorization | SDProp chép DACL độc hại vào nhóm đặc quyền |
| DCSync | Authorization + protocol | Lợi dụng quyền replication để kéo hash |
| ESC1 | Authentication | CA cấp cert với SAN do người xin tự chọn |
| GPO abuse | Authorization + execution | Sửa GPO để chạy code SYSTEM trên máy khác |
| SYSVOL credential | Credential storage | Password nằm trong file/script/description |

⇒ Một kỹ thuật tấn công thường bẻ gãy 1 trong 3 lớp hoặc lợi dụng khoảng trống giữa chúng

## Bản đồ giao thức → kỹ thuật

| Giao thức | Credential được dùng | Kỹ thuật tiêu biểu | Artifact chính |
| --- | --- | --- | --- |
| Kerberos | Password/hash → TGT → service ticket | AS-REP, Kerberoasting, Golden/Silver, delegation, SID history | 4768, 4769, 4770 (gia hạn TGS), 4771 (Kerberos Pre-Authentication thất bại và KDC từ chối cấp vé TGT), 5136 (modify attribute AD) |
| NTLM | NT hash / challenge-response | Relay, poisoning, pass-the-hash, overpass-the-hash | 4624, 4625, 4776 (xác thực user trên AD sử dụng NTLM), Sysmon 3 |
| LDAP | Simple bind / SASL / GSSAPI | Anonymous bind, ACL recon, DCSync preparation | 4662, 5136, 1644 |
| SMB | NTLM/Kerberos, guest/anonymous | PsExec, share access, relay, PtH | 5140, 5145, 7045, 4688 |
| RPC | NTLM/Kerberos, RPC auth level | SCM/registry/SAM abuse | 4624 type 3, 7045 |
| MSSQL | SQL login / Windows auth | Impersonation, xp_cmdshell, linked server | 4624, 4688, SQL audit |
| RDP | NLA/CredSSP, NTLM/Kerberos | RDP login, Restricted Admin, session hijack | 4624 type 10, 1149, 21/22/25 |
| HTTP/IIS | Anonymous / Windows auth | Web shell, upload, NTLM relay to ADCS | IIS log, 4688, 5145 |
| WinRM | Kerberos/NTLM/Basic | Remote PowerShell | 4624, 4688, 4103/4104 |
| PKI/ADCS | Certificate + private key | ESC1, ESC8, PKINIT, Shadow Credentials | 4886 (yêu cầu cấp chứng chỉ ADCS)/4887 (yêu cầu được phê duyệt và cấp), 4768 PKINIT, 5136 |

# 1. Nền tảng danh tính và xác thực trong AD

## 1.1. Principal, SID và các định danh

Trong AD, mọi thứ có thể được cấp quyền đều là một **security principal**

| Loại | Ví dụ | Định danh chính |
| --- | --- | --- |
| User | `jon.snow` | `objectSid` + `sAMAccountName` |
| Computer | `DC01$` | `objectSid` + `dNSHostName` |
| Group | `Domain Admins` | `objectSid` + `sAMAccountName` |
| Service account | `sql_svc`, `gMSA_SQL$` | `objectSid` + SPN + password/key |
| Trust | `NORTH` | `trustedDomainName` + trust key |

Các định danh hay gặp:

```
distinguishedName : CN=Jon Snow,OU=Night Watch,DC=north,DC=sevenkingdoms,DC=local
sAMAccountName    : jon.snow          (logon name, tối đa 20 ký tự)
userPrincipalName : jon.snow@north.sevenkingdoms.local
objectGUID        : 128-bit, không đổi khi move/rename
objectSid         : S-1-5-21-<domain>-<RID>
servicePrincipalName : HTTP/thewall.north.sevenkingdoms.local
```

**SID** là thứ thực sự được dùng trong token và ACE. Domain SID có dạng:

```
S-1-5-21-<domain1>-<domain2>-<domain3>-<RID>
```

RID quan trọng:

RID của domain nằm dưới `S-1-5-21-<domain>`; các nhóm BUILTIN (Administrators, Operators...) nằm dưới **S-1-5-32** — hai không gian khác nhau, đừng trộn:

**Domain (S-1-5-21-...):**

| RID | Principal |
| --- | --- |
| 500 | Administrator (built-in) |
| 502 | krbtgt |
| 512 | Domain Admins |
| 513 | Domain Users |
| 514 | Domain Guests |
| 515 | Domain Computers |
| 516 | Domain Controllers |
| 518 | Schema Admins |
| 519 | Enterprise Admins |
| 520 | Group Policy Creator Owners |
| 525 | Protected Users |
| 526 | Key Admins |
| 527 | Enterprise Key Admins |

**BUILTIN (S-1-5-32-...) — nhóm cục bộ trên từng máy:**

| RID | Principal |
| --- | --- |
| 544 | Administrators |
| 548 | Account Operators |
| 549 | Server Operators |
| 550 | Print Operators |
| 551 | Backup Operators |
| 552 | Replicator |

## 1.2. Security descriptor, DACL và ACE

Mỗi object AD có một `nTSecurityDescriptor`  

```text
SECURITY_DESCRIPTOR
├── Owner SID          : ai sở hữu object
├── Group SID          : group chính (ít dùng trong AD)
├── SACL               : audit ACE — "ghi log khi ai làm gì"
├── DACL               : access ACE — "ai được làm gì"
└── Control flags      : inheritance, protection,...
```

**DACL** là danh sách **ACE** (Access Control Entry). Mỗi ACE trả lời:

```
WHO     + WHAT (access mask / extended right) + ALLOW/DENY + INHERITANCE
```

| Loại | Ý nghĩa |
| --- | --- |
| `ACCESS_ALLOWED_ACE` | Cho phép một quyền cụ thể |
| `ACCESS_DENIED_ACE` | Từ chối; được đánh giá trước allow |
| `ACCESS_ALLOWED_OBJECT_ACE` | Cho phép trên property/extended right cụ thể |
| `ACCESS_DENIED_OBJECT_ACE` | Từ chối trên property/extended right cụ thể |
| `SYSTEM_AUDIT_ACE` | ACE trong SACL, dùng để audit |

## 1.3. Extended rights — quyền "đặc biệt" không nằm trong access mask

Nhiều quyền AD không phải bit đơn giản mà là control access right có **GUID** riêng

| Tên | GUID | Cho phép |
| --- | --- | --- |
| `User-Force-Change-Password` | `00299570-246d-11d0-a768-00aa006e0529` | Đổi password user mà không cần biết password cũ |
| `DS-Replication-Get-Changes` | `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` | Kéo replication thay đổi |
| `DS-Replication-Get-Changes-All` | `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` | Kéo cả secret (DCSync) |
| `DS-Replication-Get-Changes-In-Filtered-Set` | `89e95b76-444d-4c62-991a-0facbeda640c` | Replication filtered set |
| `Self-Membership` | (control access right trên `member`) | Tự thêm mình vào group |
| `WriteMember` / `AddMember` | (property right trên `member`) | Thêm/xóa member |

## 1.4. Token, login session và LSASS

Sau khi xác thực thành công, Windows tạo một access token gắn với logon session

```text
ACCESS_TOKEN
├── User SID
├── Group SIDs (kể cả SID history / ExtraSids)
├── Privileges (SeDebugPrivilege, SeImpersonatePrivilege,...)
├── Integrity level (Low / Medium / High / System)
├── Logon SID + Session ID
├── Token type (Primary / Impersonation)
└── Linked token (UAC elevation)
```

Token là thứ được kiểm tra khi truy cập một object, KHÔNG PHẢI username trong eventlog — quyền đến từ các SID trong token

Logon types trong event ID 4624

| Type | Tên | Ý nghĩa |
| --- | --- | --- |
| 2 | Interactive | Đăng nhập tại console |
| 3 | Network | Truy cập share, SMB, IIS, SQL |
| 4 | Batch | Scheduled task |
| 5 | Service | Service account |
| 7 | Unlock | Mở khóa máy |
| 8 | NetworkCleartext | Credential gửi dạng cleartext (Basic auth) |
| 9 | NewCredentials | `runas /netonly`, credential mới cho phiên |
| 10 | RemoteInteractive | RDP |
| 11 | CachedInteractive | Logon bằng cached credential |

**Các giá trị phổ biến của trường "Logon Process" trong 4624** — lưu ý phân biệt: `LogonProcessName` là *tiến trình/nguồn tạo phiên đăng nhập*, còn `AuthenticationPackageName` (Negotiate / Kerberos / NTLM) là *gói xác thực* mà Negotiate chọn. Đây là hai trường khác nhau, đừng trộn:

- **`User32`** — phiên tương tác cục bộ (Logon Type 2) hoặc Remote Desktop (Type 10), người dùng thao tác trên giao diện đồ họa.
- **`Kerberos`** — phiên được xác thực bằng Kerberos (môi trường domain: truy cập share, dịch vụ mạng, đăng nhập máy trạm).
- **`NtLmSsp`** *(hoặc NTLM)* — xác thực NTLM/Negotiate khi không dùng Kerberos; thường đi kèm `AuthenticationPackageName = NTLM`.
- **`Advapi`** — phiên tạo qua API đăng nhập của `advapi32.dll` (thường là service/ứng dụng tự xác thực, một số trường hợp liên quan web/IIS).
- **`Service`** *(hoặc ScrSsp)* — đăng nhập cho Windows Service khi khởi động/chạy ngầm (Logon Type 5).

**LSASS** (`lsass.exe`) giữ credential material:

| Provider | Nội dung |
| --- | --- |
| `msv1_0` | NT hash / LM hash của local + domain logon |
| `kerberos` | TGT, service ticket, session key |
| `wdigest` | Plaintext password nếu `UseLogonCredential=1` |
| `tspkg` | Credential cho Terminal Services |
| `livessp` | Live ID (cũ) |

> **Vì sao PtH/PtT hiệu quả:** service ticket/TGT và NT hash nằm trong LSASS; kẻ tấn công có quyền đọc LSASS (SeDebugPrivilege/Admin) có thể lấy và dùng lại mà không cần password. Credential Guard cô lập các secret này khỏi LSASS thông thường.
> 

**Privilege đáng chú ý:**

| Privilege | Dùng để |
| --- | --- |
| `SeDebugPrivilege` | Mở process khác (LSASS) để đọc memory |
| `SeImpersonatePrivilege` | Mạo danh token (MSSQL `xp_cmdshell`, Potato) |
| `SeAssignPrimaryTokenPrivilege` | Gán token cho process mới |
| `SeBackupPrivilege` | Đọc file bỏ qua ACL (NTDS.dit, SAM) |
| `SeRestorePrivilege` | Ghi file bỏ qua ACL; hỗ trợ SID history |
| `SeTakeOwnershipPrivilege` | Chiếm owner object |
| `SeEnableDelegationPrivilege` | Cấu hình delegation |
| `SeTcbPrivilege` | Act as part of the operating system |

## 1.5. Domain, trust, GC và replication

```text
Forest: sevenkingdoms.local
├── Domain: sevenkingdoms.local (forest root)
│   ├── DC01: KDC, LDAP, DNS, GC, ADCS
│   └── krbtgt (khóa ký TGT của domain)
└── Domain: north.sevenkingdoms.local (child)
├── DC02: KDC, LDAP, DNS, GC
└── krbtgt (khóa ký TGT của north)
```

| Thành phần | Vai trò |
| --- | --- |
| `ntds.dit` | Database AD trên DC |
| `SYSVOL` | File share chứa GPO, script, policy |
| GC | Global Catalog — bản sao một phần toàn forest |
| FSMO | 5 vai trò schema/domain/PDC/RID/infrastructure |
| Replication | DRSUAPI giữa DC; cũng là cơ chế DCSync lợi dụng |
| Trust | Quan hệ xác thực giữa domain/forest |

**Trust attributes** đáng chú ý:

| Attribute | Ý nghĩa |
| --- | --- |
| `WITHIN_FOREST` | Trust trong cùng forest; SID history có thể đi qua |
| `QUARANTINED_DOMAIN` | Bật SID filtering (chặn SID ngoài domain) |
| `FOREST_TRANSITIVE` | Trust forest |
| `TREAT_AS_EXTERNAL` | Trust ngoài forest nhưng xử lý như external |
| `CROSS_ORGANIZATION` | Trust cross-org, có thể hạn chế TGT delegation |

> **SID filtering** là hàng rào quan trọng: nếu bật, SID không thuộc domain tin cậy sẽ bị loại khỏi token/PAC khi đi qua trust. Golden Ticket với `ExtraSids` và SID history thường cần trust không quarantine hoặc kiểm soát được hai phía.
> 

## 1.6. SPN, service account và khóa dịch vụ

**Service Principal Name (SPN)** định danh một service instance:
`<service class>/<host>[:port][/<name>]`

- SPN được lưu trong thuộc tính `servicePrincipalName` của user/computer.
- Khi client yêu cầu service ticket, KDC map SPN → account sở hữu SPN → dùng khóa của account đó mã hóa ticket.
- Computer account tự động có SPN `HOST/<name>` và các SPN dịch vụ chuẩn.
- `setspn -L <account>` liệt kê; SPN trùng gây lỗi xác thực.

**Service account** có thể là:

| Loại | Khóa | Ghi chú |
| --- | --- | --- |
| User account + SPN | Password hash | Phổ biến trong lab; dễ Kerberoasting nếu password yếu |
| Computer account | Machine password (120 ký tự random) | Khó crack; nhưng có thể bị RBCD/delegation |
| gMSA | 240 ký tự, tự rotate | Không crack được bằng wordlist thông thường |
| MSA | Tự rotate | Ít dùng |

> **Kerberoasting nhắm vào đâu:** bất kỳ account nào có SPN và dùng password yếu (mã hóa RC4). Computer account cũng có SPN nhưng password machine rất mạnh, nên thực tế ưu tiên user service account.
> 

## 1.7. Authentication ≠ Authorization ≠ Audit

| Câu hỏi | Cơ chế | Ví dụ thất bại |
| --- | --- | --- |
| Anh là ai? | Kerberos, NTLM, PKINIT, TLS | AS-REP roasting, Kerberoasting, PtH |
| Anh được làm gì? | Token + DACL + privilege | ACL chain, AdminSDHolder, RBCD |
| Ai đã thấy? | Audit policy + SACL + log | SACL rỗng → không có 4662; không bật 4886 → không thấy cert |

Một lỗi phổ biến khi đọc tài liệu tấn công là chỉ nhìn **lệnh** mà bỏ qua **cấu trúc dữ liệu**. Ví dụ:

- `secretsdump -just-dc` không "hack" DC; nó gọi **DRSUAPI (Directory Replication Service Remote Protocol)** và yêu cầu quyền replication.
- `certipy req -upn administrator` không "forge" cert; nó yêu cầu CA ký cert với SAN do client cung cấp.
- `Rubeus s4u` không "đánh cắp" TGT; nó dùng **S4U2Self/S4U2Proxy** để xin service ticket thay mặt user.

# 2. Kerberos — xác thực, vé, PAC và delegation

Kerberos là giao thức xác thực mặc định của AD. Điểm cốt lõi: **client không gửi password đến service**. Client chứng minh identity với KDC, nhận một **ticket** (vé), rồi dùng ticket để chứng minh với service.

## 2.1. Thành phần và cấu trúc vé

![img-01.png](images/img-01.png)

**Bước 1:** User cấp username, password và domain name cho máy client.

**Bước 2:** Client đóng gói một package gọi là **authenticator** — nội dung chủ yếu là **timestamp hiện tại** (kèm một vài trường phụ), được mã hóa bằng khóa dẫn xuất từ password của người dùng. Timestamp chính là cơ chế chống replay: authenticator quá cũ sẽ bị từ chối.

**Bước 3:** Client gửi encrypted authenticator đó tới KDC (Key Distribution Center).

**Bước 4:** KDC tra username đang gửi request, lấy khóa tương ứng từ database, tiến hành giải mã authenticator. Giải mã được và timestamp hợp lệ thì danh tính của user được xác minh là đúng.

**Bước 5:** Nếu verify thành công, KDC (cụ thể là AS — Authentication Server) tạo ra một ticket mã hóa bằng khóa của `krbtgt` (chính là hash password của user krbtgt trên AD) và gửi về client. Ticket đó gọi là **Ticket Granting Ticket (TGT)**.

**Bước 6:** Ticket sau khi nhận được lưu trữ trong Kerberos tray của client và được sử dụng để truy cập vào Server trong 1 thời gian nhất định (thường là 10 tiếng). Đến đây thì người dùng đã được xác thực trong domain.

**Bước 7:** Nếu Client cần truy cập vào một Server/service khác, nó sẽ gửi ticket gốc (TGT) tới KDC + yêu cầu truy cập tài nguyên mới.

![img-02.png](images/img-02.png)

**Bước 8.** KDC giải mã ticket bằng khóa của `krbtgt` — thông qua ticket, KDC xác nhận được identity của user đã được xác thực trước đó.

**Bước 9.** KDC tạo và gửi service ticket mới để client truy cập tài nguyên mới. Ticket này được mã hóa bằng **khóa của dịch vụ đích** (hash password của account sở hữu SPN — service account hoặc computer account), không phải key của KDC. Lý do: hash password của service là thông tin bí mật duy nhất mà cả KDC và service cùng biết — KDC dùng nó mã hóa, service sau đó tự giải mã.

**Bước 10.** Client lưu ticket vào Kerberos tray và gửi bản sao tới Server cần xác thực.

**Bước 11.** Server dùng khóa của chính mình (khóa của account sở hữu SPN) để giải mã ticket.

**Bước 12.** Nếu decrypt được => ticket hợp lệ, sau đó server dựa vào ACL (access control list) để cấp quyền cần thiết cho client.

**Cấu trúc một ticket (RFC 4120):**

```
Ticket
├── tkt-vno
├── realm
├── sname            : service principal (vd: krbtgt/REALM hoặc HTTP/host)
└── enc-part         : EncTicketPart, mã hóa bằng long-term key của service
    ├── flags
    ├── key            : session key
    ├── crealm / cname : client realm/name
    ├── transited      : các realm/service đã đi qua
    ├── authtime / starttime / endtime / renew-till
    ├── caddr          : địa chỉ client (nếu có)
    └── authorization-data : PAC
```

**Điểm cực kỳ quan trọng:** service không cần biết password của client. Service chỉ cần khóa của chính nó để giải mã `enc-part`, lấy session key, rồi dùng session key kiểm tra authenticator. Đây là lý do ticket có thể bị **forge** nếu khóa của service hoặc `krbtgt` bị lộ.

## 2.2. AS exchange — lấy TGT

Mục tiêu: chứng minh identity với KDC và nhận TGT.

```
Client                                      KDC (AS)
  │                                            │
  │  AS-REQ                                    │
  │  ├─ cname = user                           │ [User đang xin TGT]
  │  ├─ realm = REALM                          │ [Domain/realm]
  │  ├─ sname = krbtgt/REALM                   │ [krbtgt/<REALM>]
  │  ├─ etype = danh sách encryption types     │
  │  ├─ nonce                                  │
  │  └─ padata: PA-ENC-TIMESTAMP (nếu preauth) │
  │───────────────────────────────────────────►│
  │                                            │ kiểm tra user, preauth,
  │                                            │ khóa, PAC, policy
  │  AS-REP                                    │
  │  ├─ ticket (TGT) mã hóa bằng krbtgt key    │
  │  └─ enc-part mã hóa bằng user key          │
  │◄───────────────────────────────────────────│
  │                                            │
  │  decrypt enc-part bằng user key            │
  │  → session key + TGT                       │
```

**AS-REQ** chứa:

| Trường | Ý nghĩa |
| --- | --- |
| `cname` | User đang xin TGT |
| `realm` | Domain/realm |
| `sname` | `krbtgt/<REALM>` |
| `kdc-options` | Forwardable, renewable, proxiable,... |
| `till` / `rtime` | Thời hạn / thời gian gia hạn |
| `nonce` | Chống replay |
| `etype` | Các encryption type client hỗ trợ |
| `padata` | Pre-authentication data |

**Pre-authentication** là bước client chứng minh mình biết khóa:

- `PA-ENC-TIMESTAMP`: client mã hóa timestamp hiện tại bằng long-term key.
- Nếu user **không** có pre-auth (`DONT_REQ_PREAUTH`), KDC bỏ qua bước này và trả AS-REP ngay. Đây là cơ sở của **AS-REP Roasting**.
- Nếu có pre-auth nhưng client chưa gửi, KDC trả `KDC_ERR_PREAUTH_REQUIRED` kèm `PA-ETYPE-INFO2` (salt, etype); client thử lại với timestamp đã mã hóa.

**AS-REP** chứa:

| Phần | Mã hóa bằng | Nội dung |
| --- | --- | --- |
| `ticket` (TGT) | Khóa của `krbtgt` | Session key, client info, PAC, thời hạn |
| `enc-part` | Khóa của user | Session key, nonce, flags, PAC |

Client giải mã `enc-part` bằng khóa của mình, lấy session key, lưu TGT + session key vào LSASS (`kerberos` provider). Từ đây client không cần password nữa, chỉ cần TGT.

> **Vì sao AS-REP có thể bị crack offline:** AS-REP `enc-part` được mã hóa bằng khóa dẫn xuất từ password user. Kẻ tấn công có AS-REP có thể thử password offline, không tương tác với DC, không bị lockout.
> 

![img-04.png](images/img-04.png)

### AS-REP Roasting — khai thác no-preauth

> **Tham khảo:** rút gọn từ [Kỹ thuật Attacking Kerberos — AS-REP Roasting | VNPT Cyber Immunity](https://sec.vnpt.vn/tin-tuc/blog/ky-thuat-attacking-kerberos-as-rep-roasting).

Khai thác đúng điều kiện đã nêu ở phần pre-authentication. Điểm mấu chốt nằm ở thuộc tính `userAccountControl` của account (khác với cơ chế User Account Control của Windows): flag `DONT_REQUIRE_PREAUTH (0x400000)` — account **không** yêu cầu Kerberos pre-authentication, thường gặp ở các ứng dụng cũ không hỗ trợ pre-auth.

Khi flag này được bật, bất kỳ ai kết nối được tới DC — kể cả chưa có domain account — chỉ cần biết username là có thể gửi AS-REQ thay user đó và nhận về AS-REP có phần mã hóa crack offline được.

Trong lab: trên DC, chọn user test và tick "Do not require Kerberos preauthentication":

![img-03.png](images/img-03.png)
*Hình: bật tùy chọn "Do not require Kerberos preauthentication" trên user test trong AD Users and Computers (nguồn: VNPT Cyber Immunity).*

Khi tài khoản bật thuộc tính `DONT_REQ_PREAUTH`:

1. Attacker gửi AS-REQ không có pre-authentication.
2. DC vẫn cấp AS-REP.
3. DC ghi nhận Event ID 4768.
4. Attacker lấy phần encrypted response để crack password offline.

`PreAuthType = 0 (0 – không có pre-authentication)` kết hợp với `Status = 0x0` là tín hiệu quan trọng để phát hiện AS-REP Roasting.

**Vì sao hiệu quả:**

- Không cần credential hợp lệ trước.
- Không cần gửi password đến DC → không bị lockout.
- AS-REP `enc-part` chứa session key + metadata, mã hóa bằng khóa dẫn xuất từ password.
- Hash crack được offline; password yếu → lộ nhanh.

**Artifact:**

- 4768 `PreAuthType = 0` (không preauth), `TicketEncryptionType` RC4 hoặc AES, `Status = 0x0`.
- 4768 có thể xuất hiện từ IP lạ; volume thấp (một request/user).
- Nếu bật Kerberos audit, 4768 success với `PreAuthType=0` là tín hiệu rõ.

**Hardening:**

- Bỏ `DONT_REQ_PREAUTH` cho mọi account.
- Password dài/ngẫu nhiên; ưu tiên AES.
- Alert 4768 `PreAuthType=0`.
- Không dùng account no-preauth trừ dịch vụ đặc biệt.

## 2.3. Kerberoasting — lấy service ticket để crack service account

**Điều kiện:** bất kỳ user domain đã xác thực nào cũng có thể yêu cầu TGS cho một SPN. Không cần quyền đặc biệt.

**Luồng:**

```
Attacker (đã có TGT)                       KDC (TGS)
  │  TGS-REQ                                 │
  │  ├─ TGT + authenticator                  │
  │  ├─ sname = SPN của service              │
  │  └─ etype = 23 (RC4)                     │
  │─────────────────────────────────────────►│
  │                                          │ tìm account sở hữu SPN
  │  TGS-REP                                 │
  │  └─ service ticket mã hóa bằng service key
  │◄─────────────────────────────────────────│
  │                                          │
  │  offline: crack service ticket           │
```

**Vì sao hiệu quả:**

- KDC không kiểm tra người xin có được phép dùng service hay không; chỉ cần user hợp lệ.
- Service ticket được mã hóa bằng **long-term key của service account**.
- Nếu service account dùng password yếu → crack offline.
- RC4 (`0x17`) rất nhanh; AES chậm hơn nhưng vẫn khả thi với wordlist.
- Không lockout vì không đăng nhập sai.

**Ai bị nhắm:**

- User account có SPN và password yếu.
- Service account cũ (`sql_svc`, `iis_svc`, ...).
- Computer account (`$`) cũng có SPN nhưng password machine rất mạnh; thường bị loại khỏi alert để giảm false positive.
- Các account có SPN “honeypot” có thể dùng để phát hiện.

**Artifact:**

- 4769 `ServiceName` không kết thúc bằng `$`; `TicketEncryptionType = 0x17`; `Status = 0x0`.
- Volume lớn từ một `TargetUserName`/`IpAddress` trong thời gian ngắn.
- `ServiceName` là các SPN ít dùng hoặc hàng loạt SPN khác nhau.
- Không có 4768 tương ứng nếu attacker dùng TGT có sẵn; nhưng thường có 4768 trước đó.

**Hardening:**

- gMSA/MSA cho service; password dài, tự rotate.
- Tắt RC4/DES; chỉ AES.
- Least privilege cho service account.
- Alert 4769 RC4 + SPN không phải machine account; baseline theo `ServiceName`/`TargetUserName`.
- Honeypot SPN.

**Phân biệt AS-REP và Kerberoasting:**

- AS-REP: crack **TGT** (`enc-part` của AS-REP), điều kiện no-preauth.
- Kerberoasting: crack **service ticket** (TGS-REP), điều kiện có SPN + user hợp lệ.
- Cả hai đều offline, không lockout; khác event (4768 vs 4769) và hash format.

## 2.4. Golden Ticket, Silver Ticket và SID History

### Golden Ticket

**Cần:** khóa `krbtgt` (NT hash/AES key).

- Tự tạo một TGT hợp lệ, mã hóa bằng khóa `krbtgt`.
- Tự tạo PAC, ký `PAC_PRIVSVR_CHECKSUM` bằng khóa `krbtgt`.
- Có thể thêm `ExtraSids` (ví dụ SID của Enterprise Admins) để vượt domain.
- Inject TGT vào LSASS hoặc dùng trực tiếp từ file ccache.

**Vì sao qua được:** KDC/service không phân biệt TGT do KDC cấp hay do attacker tạo, miễn chữ ký `krbtgt` hợp lệ. TGT có thể có thời hạn tùy ý.

**Hạn chế:** nếu `krbtgt` đổi password **hai lần**, khóa cũ không còn hiệu lực; Golden Ticket cũ chết. Đây là lý do quy trình IR khuyến nghị reset `krbtgt` hai lần.

**Artifact:**

- 4769 nhưng **không có 4768** tương ứng (TGT không do KDC cấp).
- TGT có thời hạn bất thường, `TransitedServices` lạ, `TicketOptions` lạ.
- 4624 type 3/10 với user bất thường; 4672 special privileges.
- Không có 4768 trong khoảng thời gian tương ứng.

### Silver Ticket

**Cần:** khóa của service account (NT hash/AES key).

- Tự tạo service ticket cho một service cụ thể (SPN), mã hóa bằng khóa service.
- Tự tạo PAC, ký `PAC_SERVER_CHECKSUM` bằng khóa service.
- Gửi trực tiếp đến service; **không đi qua KDC**.

**Vì sao qua được:** service chỉ kiểm tra chữ ký bằng khóa của mình; không có 4769 vì không có TGS-REQ. Nếu PAC validation không bật, service tin ticket.

**Hạn chế:** chỉ ảnh hưởng service đó (SMB, MSSQL, HTTP, ...); không phải toàn domain như Golden. Nếu service account đổi password, ticket chết.

**Artifact:**

- 4624 trên target service nhưng **không có 4769** trên DC cho service đó.
- 4769 vắng mặt; 4624 type 3 với Kerberos.
- Sysmon 3/5145 trên target; không có TGS request tương ứng.

### SID History

Phần này chỉ ghi đúng góc nhìn của vé: thuộc tính `sIDHistory` chứa SID cũ (khi migrate domain), trong PAC các SID này nằm ở `ExtraSids` — nên trong Golden Ticket, `ExtraSids` có thể chứa SID bất kỳ (ví dụ Enterprise Admins của forest root) mà không cần ghi `sIDHistory` vào object nào.

Cơ chế đầy đủ, lạm dụng, SID filtering trên trust và artifact (4765/4766) xem ở mục 4.6.

## 2.5. PKINIT

**PKINIT (Public Key Cryptography for Initial Authentication)** là phần mở rộng của giao thức xác thực Kerberos, cho phép người dùng xác thực với hệ thống bằng **certificate và cặp khóa công khai/khóa bí mật** thay vì sử dụng mật khẩu theo cơ chế Kerberos thông thường.

Trong Kerberos thông thường, bước xác thực ban đầu (**AS-REQ**) dựa trên khóa bí mật được tạo từ mật khẩu của người dùng. Với PKINIT, cơ chế này được thay thế bằng xác thực dựa trên mật mã khóa công khai.

**Luồng hoạt động cơ bản khi bị khai thác AD CS ESC1:**

- **1. Lợi dụng cấu hình sai của AD CS (ESC1):** Attacker lợi dụng certificate template cho phép người yêu cầu tự chỉ định danh tính trong **Subject/SAN** và có khả năng sử dụng certificate cho mục đích xác thực. Attacker gửi yêu cầu tới AD CS và yêu cầu cấp certificate mang danh tính của một tài khoản đặc quyền.
- **2. AD CS cấp certificate:** Nếu các điều kiện của template cho phép, CA cấp certificate cho attacker. Certificate này gắn với danh tính của tài khoản mục tiêu, mặc dù attacker không sở hữu mật khẩu của tài khoản đó.
- **3. Thực hiện PKINIT:** Attacker sử dụng certificate và private key tương ứng để gửi **AS-REQ** tới KDC. Trong yêu cầu PKINIT, attacker chứng minh quyền sở hữu private key tương ứng với certificate.
- **4. KDC xác minh:** Domain Controller/KDC kiểm tra certificate dựa trên CA được tin cậy, kiểm tra thông tin identity và xác minh bằng chứng sở hữu private key.
- **5. Cấp TGT:** Nếu xác thực thành công, KDC cấp **Kerberos TGT** cho identity được xác thực trong certificate. Attacker có thể sử dụng TGT này để tiếp tục xác thực Kerberos và truy cập các tài nguyên mà identity đó có quyền.

> **Điểm quan trọng:** ESC1 không phải là lỗ hổng nằm trong PKINIT. **ESC1 là bước giúp attacker có được certificate mang identity của tài khoản mục tiêu; PKINIT là cơ chế sau đó được sử dụng để biến certificate này thành phương thức xác thực Kerberos.**
> 

## 2.6. Shadow Credentials

**Thuộc tính:** `msDS-KeyCredentialLink` trên user/computer. Đây là cơ chế “Key Trust” của Windows Hello for Business: lưu public key của một credential.

**Cấu trúc `KeyCredential`:**

```
KeyCredential
├── Version
├── Identifier       : GUID
├── KeyMaterial      : public key (DER)
├── KeyUsage         : NGC / STK / FIDO...
├── DeviceId
└── CreationTime
```

**Tấn công:**

1. Attacker có quyền ghi `msDS-KeyCredentialLink` trên victim (GenericWrite/WriteProperty).
2. Thêm một `KeyCredential` chứa public key của attacker.
3. Attacker giữ private key tương ứng.
4. Gửi AS-REQ PKINIT với cert tự ký; KDC map key credential → victim.
5. Nhận TGT của victim.

**Artifact:**

- 5136 — thuộc tính `msDS-KeyCredentialLink` của victim vừa bị ghi thêm `KeyCredential` (vết sạch nhất: attribute này hầu như chỉ đụng tới khi provision Windows Hello hoặc khi có attack).
- 4768 — AS-REQ PKINIT với `TargetUserName` = victim từ IP/máy lạ (client xác thực bằng KeyCredential thay password).
- Bản ghi truy cập object với quyền ghi property trên victim (nếu SACL bật).

**Hardening:**

- Thu hẹp quyền GenericWrite/WriteProperty trên object Tier 0 — quyền ghi attribute này hiếm khi cần cấp cho user thường.
- Bật SACL cảnh báo trên `msDS-KeyCredentialLink` cho object nhạy cảm.
- Baseline số lượng KeyCredential theo user: KeyCredential mới trên account không dùng Windows Hello for Business là bất thường.
- Theo dõi 4768 PKINIT từ nguồn lạ đối với account không dùng certificate.

## 2.7. Artifact Kerberos — bảng tra nhanh

| Event | Tên | Field quan trọng | Dùng để phát hiện |
| --- | --- | --- | --- |
| 4768 | TGT requested | `TargetUserName`, `ServiceName`, `PreAuthType`, `TicketEncryptionType`, `Status`, `IpAddress` | AS-REP (PreAuthType=0), RC4 bất thường |
| 4769 | Service ticket requested | `TargetUserName`, `ServiceName`, `TicketEncryptionType`, `TransitedServices`, `Status`, `IpAddress` | Kerberoasting (RC4, SPN user), delegation |
| 4770 | Service ticket renewed | `TargetUserName`, `ServiceName` | Renewal bất thường |
| 4771 | Pre-auth failed | `TargetUserName`, `Status`, `IpAddress` | Password spray, lỗi preauth |
| 4776 | NTLM credential validation | `TargetUserName`, `PackageName`, `Workstation`, `Status` | NTLM/PtH (không phải Kerberos) |
| 5136 | Directory object changed | `ObjectDN`, `AttributeLDAPDisplayName`, `AttributeValue`, `SubjectUserName` | Sửa SPN, delegation, RBCD, KeyCredential |

## 2.8. PAC — phần "quyền" nằm bên trong vé

Hãy hình dung Kerberos giống một rạp phim. Client xin vé ở quầy (KDC), rồi đưa vé cho bảo vệ cửa (service). Bảo vệ chỉ cần kiểm tra vé có đúng tem của rạp không — anh ta không cần biết khách mua vé bằng tiền mặt hay thẻ, cũng không cần gọi lại quầy xác nhận.

Nhưng một tấm vé nếu chỉ ghi "khách vào cửa" thì bảo vệ biết được gì? Anh ta còn cần biết khách được ngồi ghế nào, có được vào phòng VIP không. 

Trong Kerberos, phần thông tin đó gọi là **PAC (Privilege Attribute Certificate)** — một gói dữ liệu đính kèm trong vé, do **KDC** tạo và ký, liệt kê user thuộc những nhóm nào, có những quyền gì. Service đọc PAC để dựng access token cho user, không phải hỏi lại DC từng request.

Cấu trúc:

```
PAC
├── PAC_LOGON_INFO       : user thuộc nhóm nào (SID), cờ tài khoản ra sao
│                          └── bên trong có ExtraSids — chính là chỗ SID history nằm
├── PAC_SERVER_CHECKSUM  : chữ ký bằng khóa của service
├── PAC_PRIVSVR_CHECKSUM : chữ ký bằng khóa của krbtgt
└── PAC_S4U_DELEGATION_INFO : ghi lại "ai đi thay ai" khi có delegation
```

⇒ **Golden Ticket** và **Silver Ticket** đều quy về một câu: ai cầm được khóa ký PAC thì người đó tự viết lại được phần "khách này ngồi ghế nào" trong vé.

- Có khóa `krbtgt` → tự ký `PAC_PRIVSVR_CHECKSUM` → một vé "khách VIP toàn quyền" mà quầy bán vé không hề bán  ⇒ **Golden Ticket.**
- Có khóa của service → tự ký `PAC_SERVER_CHECKSUM` → vé giả nhưng đúng tem của riêng bảo vệ cửa đó ⇒ **Silver Ticket.**

Vì sao hệ thống không tự phát hiện? Vì service có cách kiểm tra — gọi lại KDC xác thực chữ ký PAC (PAC validation) — nhưng đó là tùy chọn. PAC sinh ra chính là để service không phải round-trip về DC; bắt service gọi lại là phủ nhận lý do tồn tại của nó. Nên thực tế nhiều dịch vụ không bật, hoặc bật nhưng cache kết quả. Hiệu năng được đánh đổi thành điểm yếu, một lần nữa.

> Lưu ý khi làm lab: PAC không hiện trực tiếp trong log xác thực. Khi điều tra nghi Golden Ticket, mình dựa vào dấu hiệu gián tiếp: có bản ghi "user dùng ticket truy cập dịch vụ X", nhưng không tìm được bản ghi nào cho thấy user đã xin vé đầu tiên trước đó. TGT hiện ra từ hư không — nghĩa là nó không do KDC cấp.
> 

## 2.9. Encryption types — RC4

Khi client xin vé, nó gửi kèm danh sách các thuật toán mã hóa mà nó hỗ trợ (etype), và **KDC** chọn một thuật toán trong danh sách đó để mã hóa vé. 
Mà người xin vé lại được quyền đề xuất thuật toán.

- AES128 / AES256: dùng salt là realm + username và phải tính PBKDF2 → chậm. Không phải crack không được, chỉ là chậm đến mức không thực tế với password không quá yếu.
- RC4-HMAC: dùng thẳng NT hash làm khóa, không có salt → có thể sử dụng **hashcat** hoặc **John the Ripper**

Trên log hiện dạng hex: `0x17` là RC4, `0x12` là AES256, `0x11` là AES128. 
 "TicketEncryptionType = 0x17"  ⇒ RC4

Điều quan trọng nhất: nếu service account còn hỗ trợ RC4, attacker chỉ cần khai `etype=23` trong request là KDC trả vé RC4 đúng yêu cầu. Hạ cấp không phải là tấn công — nó là một lựa chọn hợp lệ của giao thức. Thuộc tính `msDS-SupportedEncryptionTypes` trên user/computer quyết định được phép dùng etype nào: `0x1C` nghĩa là vẫn còn RC4, `0x18` nghĩa là đã tắt RC4 chỉ còn AES.

> Ở lab GOAD-Light, các service account kiểu `sql_svc` vẫn cho RC4, nên khi chạy `GetUserSPNs.py -request -dc-ip <DC> domain/user:pass` mặc định nhận được vé RC4 về crack bằng **hashcat mode 13100**. RC4 từng là mặc định của Windows, và tắt nó làm gãy service cũ, nên rất nhiều domain thật vẫn đang ở trạng thái này.
> 

⇒ Giải pháp: tắt RC4/DES, chỉ giữ AES, chuyển service account sang gMSA. Sau đó Kerberoasting vẫn làm được kỹ thuật, nhưng tốc độ crack sẽ rơi xuống mức buộc phải bỏ cuộc — và đó chính là mục tiêu.

## 2.10. Delegation — khi service được "đi thay" user

Đây là phần khó nhất của Kerberos, và cũng là phần các tài liệu hay giải thích tệ nhất — nhảy thẳng vào tên thuộc tính mà không nói vì sao cơ chế này tồn tại. Nên bắt đầu từ ví dụ gốc.

Hãy tưởng tượng một intranet: user đăng nhập vào web server bằng form (không phải Kerberos), web server cần gọi SQL Server với tư cách user đó để SQL phân quyền đúng theo từng người. Vấn đề: web server không hề có password của user, và Kerberos vốn không cho ai "mượn" vé của người khác. AD giải quyết bằng cách cho phép cấu hình một quan hệ ủy quyền: *web server được phép đi xin vé thay mặt user*. Đó là delegation.

Bài toán ủy quyền có ba mức "lỏng" trong AD, và mỗi mức lỏng sinh ra một kiểu tấn công riêng.

### 2.10.1 Unconstrained Delegation — "được đi thay, đến bất cứ đâu"

Cấu hình: bật tùy chọn "Trust this computer for delegation to any service" (cờ `TRUSTED_FOR_DELEGATION` trong `userAccountControl`).

![img-05.png](images/img-05.png)

Diễn biến (tóm tắt từ [Kerberos Unconstrained Delegation Attack trong Active Directory | VNPT Cyber Immunity](https://sec.vnpt.vn/tin-tuc/blog/kerberos-unconstrained-delegation-attack)): user xác thực với KDC lấy TGT, xin TGS cho web service; do web server được cấu hình delegation, client phải gửi kèm **TGT nguyên vẹn** cho web service; web server cache TGT đó và dùng nó để xin TGS tới SQL thay mặt user.

**Đọc kỹ phần TGT vừa được cache:** TGT nguyên vẹn của user nằm trong bộ nhớ của web server. Đó là cái giá của unconstrained delegation. Nếu attacker chiếm web server và dump LSASS, anh ta có TGT của *mọi user vừa truy cập* — kể cả Domain Admin, nếu DA chẳng hay đi qua web server. Lúc đó pass-the-ticket là đi bất cứ đâu trong domain.

Ví dụ: không cần chờ DA tự truy cập — dùng PrinterBug (SpoolSample) ép Domain Controller chủ động xác thực tới máy delegation, bật Rubeus monitor sẵn để bắt TGT của `DC$`. TGT của máy DC cũng đủ quyền replication, tức là mở đường thẳng tới DCSync. Coercion + unconstrained delegation là một cặp bài trùng. 
Link tham khảo: [Kerberos Unconstrained Delegation Attack trong Active Directory | Blog | VNPT Cyber Immunity](https://sec.vnpt.vn/tin-tuc/blog/kerberos-unconstrained-delegation-attack)

Cách tìm các máy như vậy trong lab:

```
Get-ADComputer -Filter {TrustedForDelegation-eq $true}-Properties TrustedForDelegation
# hoặc PowerView: Get-NetComputer -UnConstrained
```

Điều đáng nói về mặt detection: đây là cấu hình hợp lệ, không có event nào "đặc trưng" báo động. TGT nằm trong LSASS là hành vi thiết kế. Cách duy nhất là inventory: có bao nhiêu máy bật cờ này, vì sao, và có máy nào của Tier 0 hay user nhạy cảm đi qua không. Câu trả lời không nằm trong log — nằm trong kiến trúc.

Phòng thủ: không dùng unconstrained nếu không thật sự cần; với account nhạy cảm, bật cờ "Account is sensitive and cannot be delegated" (`NOT_DELEGATED`) hoặc cho vào nhóm Protected Users — cả hai đều chặn việc TGT của họ bị chuyển đi.

### 2.10.2 Constrained Delegation — "được đi thay, nhưng chỉ đến các địa chỉ này"

AD rút kinh nghiệm: nếu cho đi thay thì phải chốt danh sách đích. Thuộc tính `msDS-AllowedToDelegateTo` trên account A chính là danh sách đó — ví dụ web server chỉ được đại diện user tới `MSSQLSvc/castelblack.north.sevenkingdoms.local`.

Hai kỹ thuật con làm nên cơ chế này (đặc tả MS-SFU của Microsoft):

- S4U2Self: service A nói với KDC: "hãy cấp cho tôi một service ticket *tới chính tôi*, thay mặt user X". A không cần password của X, không cần TGT của X. Ticket này đóng vai trò "bằng chứng" (evidence ticket) rằng X đã xác thực với A.
- S4U2Proxy: A mang bằng chứng đó quay lại KDC: "đây là vé chứng minh X đã đến tôi, giờ xin vé cho X tới SQL". KDC kiểm tra SQL có nằm trong `msDS-AllowedToDelegateTo` của A không, rồi cấp vé tới SQL.

Có một biến thể quan trọng: nếu bật thêm cờ `TRUSTED_TO_AUTH_FOR_DELEGATION` (protocol transition), A được gọi S4U2Self kể cả khi user chưa từng xác thực Kerberos tới A — user login bằng form chẳng hạn. Không có cờ này, A chỉ được dùng lại ticket mà user tự mang tới.

Điểm yếu? Đọc lại S4U2Self: "bằng chứng rằng X đã xác thực" được cấp mà không hề có sự tham gia của X. Nghĩa là bất kỳ ai kiểm soát được account A đều có thể được "chứng minh" là bất kỳ user nào. KDC không hỏi user có đồng ý không — nó chỉ kiểm tra cấu hình của A. Toàn bộ bảo mật của constrained delegation đặt trên một giả định rằng chỉ admin mới cấu hình được A.

Vết để lại trên log: mỗi lần S4U2Proxy chạy thành công, DC ghi một bản ghi xin service ticket mà trường `TransitedServices` có giá trị — bản ghi đó chính là câu trả lời cho câu hỏi "ticket này đi qua tay ai". Và khi ai đó sửa thuộc tính `msDS-AllowedToDelegateTo`, DC ghi một bản ghi thay đổi thuộc tính (5136) — đây là event mình để ý nhất, vì sửa thuộc tính này gần như chỉ có hai lý do: admin đổi kiến trúc, hoặc có người đang chuẩn bị attack. Cả hai đều đáng được nhắc tới.

### 2.10.3 RBCD — "người chủ đích mới là người quyết định ai được đi thay"

Constrained delegation có một rắc rối vận hành: muốn thêm một service mới vào chuỗi (web → API → SQL), admin phải sửa cấu hình trên web server. Với hàng trăm service thì cài đặt nằm rải rác khắp domain. AD giới thiệu RBCD (Resource-Based Constrained Delegation) để lật chiều cấu hình: thay vì cấu hình ở phía A, hãy để đích đến (B) tự quyết định ai được ủy quyền tới mình, qua thuộc tính `msDS-AllowedToActOnBehalfOfOtherIdentity` đặt trên object của B.

Elad Shamir, trong bài "Wagging the Dog" đặt nền cho toàn bộ hướng tấn công này, chỉ ra ngay hệ quả bảo mật của việc lật chiều: quyền cấu hình delegation chuyển từ tay admin (người có `SeEnableDelegationPrivilege`) sang tay bất kỳ ai có quyền ghi trên object B. Mà quyền ghi GenericWrite trên một computer object trong thực tế là thứ user thường vẫn có được qua chuỗi ACL. Một cấu hình tiện cho quản trị vừa biến thành một lỗ hổng trao quyền.

Chuỗi tấn công đầy đủ:

```
Attacker kiểm soát account A (thường là computer account tự tạo)
  │ 1. Ghi msDS-AllowedToActOnBehalfOfOtherIdentity trên B: "A được act on behalf"
  │ 2. S4U2Self: xin ticket thay mặt Administrator (cho A)
  │ 3. S4U2Proxy: đổi bằng chứng đó thành ticket tới B
  ▼
B nhận ticket "Administrator" hợp lệ → attacker đăng nhập B như DA
```

Một mảnh ghép khiến chuỗi này thực tế đến mức khó chịu: ai cung cấp account A? Attacker tự tạo. AD mặc định cho phép user thường join máy vào domain — thuộc tính `ms-DS-MachineAccountQuota` mặc định bằng 10. Tạo máy, có ngay computer account có SPN, đủ điều kiện chạy S4U. Nói cách khác: một quyền GenericWrite nhỏ trên một máy chủ + cấu hình mặc định của AD = chiếm máy chủ đó.

Câu hỏi mình từng thắc mắc và đã đi tìm câu trả lời: *tại sao RBCD không cần cờ `TrustedToAuthForDelegation` như constrained delegation cổ điển?* Vì KDC kiểm tra hai thứ khác nhau. Với constrained delegation, KDC nhìn vào danh sách SPN của A (`msDS-AllowedToDelegateTo`). Với RBCD, KDC của đích B nhìn vào security descriptor trên chính object B. Quyền nằm ở đâu thì kiểm tra ở đó — cờ của A không liên quan.

Vết để lại của chuỗi này rất rõ, vì có hai động tác đều để dấu:

1. Sửa thuộc tính `msDS-AllowedToActOnBehalfOfOtherIdentity` trên B → DC ghi lại "thuộc tính nào của object nào vừa bị sửa, bởi ai, lúc nào". Thuộc tính này ngoài delegation không ai có lý do đụng tới — gần như một tín hiệu dương tuyệt đối.
2. Tạo computer account mới → DC ghi lại "một máy vừa được join domain, tên gì, do ai". Attacker tạo máy xong dùng ngay rồi xóa, nhưng bản ghi vẫn nằm đó.

Hardening: đặt `ms-DS-MachineAccountQuota = 0` (không ai tự join máy được nữa), giám sát hai bản ghi ở trên, thu hẹp quyền ghi trên computer object.

### 2.10.4 Bảng so sánh 3 loại delegation

|  | Unconstrained | Constrained | RBCD |
| --- | --- | --- | --- |
| Cấu hình đặt ở đâu | trên account A | trên account A | trên chính đích B |
| Rủi ro gì | TGT user nằm trong LSASS của A | "bằng chứng" không cần user tham gia | quyền admin bị chuyển thành quyền ghi thường |
| Cần TGT của user? | có (nguyên TGT) | tùy — protocol transition thì không | không — S4U2Self tự tạo bằng chứng |
| Vết để lại | không có event đặc trưng | TransitedServices + 5136 khi sửa | 5136 trên thuộc tính + máy mới join |

## 2.11. Bảng tra nhanh — phần Kerberos còn lại

| Log / trường | Nghĩa của nó |
| --- | --- |
| 4768 với `PreAuthType=16` | có người vừa xin vé đầu tiên bằng chứng chỉ (PKINIT) — cert đang được dùng như credential |
| 4769 với `TransitedServices` khác rỗng | ticket vừa đi qua một bước delegation — "ai đó đang đi thay ai" |
| 5136 | một thuộc tính của object AD vừa bị sửa — với `msDS-AllowedToActOnBehalfOfOtherIdentity` / `msDS-AllowedToDelegateTo` / `msDS-KeyCredentialLink` thì gần như chắc chắn là attack đang chuẩn bị |
| 4741/4742 | một máy vừa được join/rời domain — mảnh ghép của chuỗi RBCD |
| `TicketEncryptionType = 0x17` | vé mã hóa RC4 — crack offline khả thi |

---

# 3. NTLM — challenge-response, relay và pass-the-hash

Kerberos có KDC đứng giữa làm trung tâm tin cậy. NTLM thì không — hai bên tự chứng minh với nhau. Đây là giao thức "cũ" (1993, kế nhiệm LAN Manager) nhưng vẫn hiện diện khắp mọi nơi vì tương thích, và vì một số ứng dụng hard-code nó. Windows thử Kerberos trước, fail thì lặng lẽ rơi về NTLM — user không bao giờ biết.

## 3.1. Ba bước bắt tay và cái giá của nó

Chuyện xảy ra giữa client và server có ba bước:

1. NEGOTIATE: client chào, nói mình biết dùng NTLM và hỗ trợ những gì.
2. CHALLENGE: server thả ra một chuỗi ngẫu nhiên 8 byte — "chứng minh anh biết password bằng cách tính gì đó từ chuỗi này".
3. AUTHENTICATE: client trả về một response tính từ NT hash + challenge.

![img-06.png](images/img-06.png)

![img-07.png](images/img-07.png)

NTLM được sinh ra để **chống replay** — bắt gói tin xong phát lại sau — **bằng challenge ngẫu nhiên** khiến response của lần này không dùng lại được cho lần khác. Nhưng nó không chống relay: response vẫn hợp lệ nếu attacker chuyển nó đi đúng chỗ, đúng lúc.

Hãy để ý một điều trong bước 3: response tính từ NT hash, không phải password. NT hash = MD4(password), là thứ Windows lưu và LSASS giữ. Nghĩa là:

- Kẻ chiếm được máy (dump LSASS hoặc SAM) có hash mà không cần password → xác thực thẳng ⇒ Pass the Hash.
- Kẻ đứng giữa bắt được challenge và response, chuyển tiếp cả hai giữa hai bên → xác thực với tư cách nạn nhân. Đó là relay. Anh ta không biết password, không cần biết.

Hai kỹ thuật đó là toàn bộ hai mặt tấn công NTLM. NTLMv1/v2 chỉ khác nhau phép tính của response — v2 thêm timestamp và client challenge nên chống replay tốt hơn — nhưng chuyện hash lộ thì vẫn như cũ, và relay thì vẫn chạy.

Một ghi chú về hash khi crack: hash bắt qua mạng (Responder) có dạng `user::domain:server_challenge:NTProofStr:blob`. NTLMv1 (hashcat 5500) yếu đến mức có rainbow table; NTLMv2 (hashcat 5600) phải crack từng hash. 
Và `LmCompatibilityLevel = 2` nghĩa là "send NTLM response only" — thường là NTLMv1, không phải NTLMv2. Tên gọi dễ hiểu ngược, mình từng nhầm.

## 3.2. Cái bắt tay bắt từ đâu — poisoning

Relay cần một ai đó chủ động xác thực tới attacker. Trên mạng Windows, "ai đó" tự xuất hiện với tần số đáng ngạc nhiên, vì một cơ chế tưởng vô hại: khi client muốn mở `\\fileserver` mà DNS không trả lời, Windows lần lượt hỏi cả subnet qua các giao thức multicast — LLMNR (UDP 5355), NBT-NS (UDP 137). Bất kỳ máy nào trong dải đều có quyền trả lời.

Responder giả làm server cho những cái tên không tồn tại. Client tin, và gửi ngay bước AUTHENTICATE với credential thật. Kết quả: attacker cầm trên tay challenge + response — crack offline nếu password yếu, hoặc relay thẳng sang một server khác (3.3).

Lưu ý về phạm vi: LLMNR/NBT-NS là multicast trong subnet, nên attacker phải nằm cùng dải với nạn nhân. Đây là lý do kỹ thuật này gắn với giai đoạn "đã vào được mạng nội bộ", không phải attack từ xa.

## 3.3. Relay — và vì sao nó chỉ chạy được khi hệ thống "thiếu" gì đó

Relay là màn kịch ba người

```
Nạn nhân                Attacker                        Server đích
   │  xin xác thực         │                                │
   │──────────────────────►│  xin xác thực                  │
   │                       │───────────────────────────────►│
   │                       │        challenge (của đích)    │
   │                       │◄───────────────────────────────│
   │  challenge            │                                │
   │◄──────────────────────│                                │
   │  response (credential)│                                │
   │──────────────────────►│  response (chuyển tiếp)        │
   │                       │───────────────────────────────►│
   │                       │        phiên với tư cách nạn nhân
```

Chú ý một chi tiết: nạn nhân tính response bằng challenge của server đích (attacker chuyển đến). Nên response đích thực chỉ có giá trị trước đúng đích đó — attack này tinh tế chứ không phải "sao chép password".

**Vì sao hệ thống không phát hiện phiên này là giả?**

- SMB signing: server bắt buộc mọi message được ký bằng session key. Attacker không có session key (nó được suy ra từ secret mà chỉ nạn nhân và đích biết) → không ký được → relay SMB thất bại.
- LDAP signing + channel binding: tương tự cho LDAP.
- EPA (Extended Protection for Authentication): gắn thông tin TLS channel vào xác thực → relay sang endpoint HTTPS thất bại.

Và đây là cái bẫy khi đọc báo cáo: SMB signing chỉ bảo vệ SMB. Một môi trường bật full SMB signing vẫn relay được sang LDAP (nếu LDAP signing chưa bật) hoặc sang web enrollment của CA — cửa sau dẫn thẳng tới ADCS, xem 3.4. Relay là game dò tìm "cửa nào chưa khóa", không phải game phá khóa.

> Cập nhật từ phía Microsoft đáng ghi chú (12/2024, MSRC): EPA được bật mặc định cho AD CS trên Windows Server 2025, và NTLM đang bị deprecate theo lộ trình (NTLMv1 mất hẳn từ Win11 24H2/Server 2025). Chuỗi relay này đang bị khóa dần từng cửa — nhưng mọi domain chưa nâng cấp thì vẫn nguyên trạng.
> 

## 3.4. Chuỗi kill: coercion → relay → ADCS → cả domain

Poisoning là *chờ* nạn nhân xác thực. Coercion là *gọi* nạn nhân xác thực — chủ động, có chủ đích. Hai "lỗ hổng hợp lệ" trong Windows làm được điều này:

- PrinterBug — interface Print Spooler (`MS-RPRN`): gọi một hàm theo dõi máy in trên DC, spooler sẽ "gọi lại" tới địa chỉ attacker.
- PetitPotam — interface EFS (`MS-EFSRPC`): tương tự qua hàm mở file mã hóa.

Kết quả: computer account của Domain Controller (`DC$`) gửi NTLM tới attacker. Từ đó chuỗi đi thẳng tới đích:

```
1. Coercion ép DC$ xác thực NTLM tới attacker
2. Relay sang HTTP enrollment của CA (http://CA/certsrv/...)
3. CA tưởng đó là DC, cấp certificate cho DC$
4. Attacker dùng cert + private key xác thực Kerberos (PKINIT) → TGT của DC$
5. DCSync bằng quyền replication của DC$ → krbtgt → toàn domain
```

 Từ con số 0 credential tới toàn domain, không cần một password hay hash nào, không cần exploit một CVE nào. Mọi bước đều là chức năng hợp lệ của Windows chạy đúng như thiết kế — chỉ sai ở cấu hình (web enrollment chạy HTTP không EPA, DC bật Print Spooler).

Vết để lại nằm rải rác trên ba máy, nên phải đối chiếu chéo mới thấy:

**1. Trên Domain Controller (DC)**

DC có hành vi truy cập `spoolss` và ngay sau đó **chủ động tạo kết nối ra ngoài** đến một địa chỉ IP bất thường. Trong điều kiện hoạt động bình thường, DC không có lý do để thực hiện kiểu kết nối này. Đây có thể là dấu hiệu DC bị **coercion**, buộc phải thực hiện xác thực NTLM tới máy của attacker.

**2. Trên Certificate Authority (CA)**

CA ghi nhận một phiên **NTLM authentication** đến từ IP bất thường. Ngay sau đó xuất hiện yêu cầu cấp certificate cho tài khoản máy **`DC$`**, đồng thời IIS ghi nhận request:

```
POST /certsrv/certfnsh.asp
```

Chuỗi sự kiện này có thể cho thấy attacker đã **relay phiên NTLM của DC đến AD CS/CA** để yêu cầu certificate đại diện cho `DC$`.

**3. Trên DC/Kerberos**

Sau khi certificate của `DC$` được cấp, xuất hiện một yêu cầu **PKINIT** từ IP của attacker. Attacker sử dụng certificate này để thực hiện xác thực Kerberos và nhận **TGT của `DC$`**.

## 3.5. Pass the Hash, Overpass the Hash, Pass the Ticket

Hai giai đoạn rất rõ: giai đoạn 1 là *trích xuất* hash (SAM, LSASS, DCSync, NTDS.dit), giai đoạn 2 là *sử dụng* hash qua các giao thức (SMB/PsExec, WMI, hoặc đổi thành Kerberos ticket). Ba kỹ thuật dưới đây thuộc giai đoạn 2:

- Pass the Hash: cầm NT hash đi xác thực NTLM thẳng. `mimikatz sekurlsa::pth`, `wmiexec.py -hashes`, `crackmapexec -H`.
- Overpass the Hash: đổi hash thành TGT Kerberos (`Rubeus asktgt /rc4:<hash>`), rồi đi tiếp bằng Kerberos. Có ý nghĩa riêng: nhiều môi trường chặn NTLM nhưng vẫn cho Kerberos — đây là đường vòng tự nhiên, và để lại vết đặc trưng là một lần xin vé đầu tiên bằng RC4 trong khi domain đã hiện đại chỉ chạy AES.
- Pass the Ticket: không cần hash — dùng lại ticket có sẵn (`Rubeus ptt`, file ccache). Vấn đề duy nhất là ticket còn hạn hay không.

Khi PtH tạo phiên đăng nhập giả để chèn hash, log sẽ có một đăng nhập với logon type 9 (NewCredentials) — kiểu đăng nhập chỉ tồn tại khi có `runas /netonly` hoặc công cụ giả lập. Còn PtH qua các giao thức thực thi (SMB/WMI) thì đăng nhập không bất thường, phải nhìn sang dấu hiệu thực thi: service mới được tạo qua SMB, hay process con của `WmiPrvSE.exe` qua WMI.

**Dấu hiệu detection**

![img-08.png](images/img-08.png)
*Hình: Sysmon Event ID 10 (ProcessAccess) — `taskmgr.exe` mở handle tới `lsass.exe` với `GrantedAccess = 0x1FFFFF`, CallTrace cho thấy gọi `MiniDumpWriteDump` (nguồn: VNPT Cyber Immunity).*

Có thể sử dụng sysmon để theo dõi sự truy cập tới tiến trình lsass.exe của các tiến trình khác (Sysmon event id 10) từ đó xác định hành vi nào là nguy hiểm dựa trên tiến trình thực thi, tần suất thực thi,… với GrantedAcess: 0x1FFFFF (full)

![img-09.png](images/img-09.png)
*Hình: Sysmon Event ID 11 (FileCreate) — `taskmgr.exe` tạo file `lsass.DMP` trong thư mục Temp, kết quả của dump LSASS (nguồn: VNPT Cyber Immunity).*

Một số công cụ khi dump bộ nhớ của lsass.exe sẽ tạo ra các file lsass.dmp trong thư mục %temp% hoặc %windows%\temp. Sự kiện này cũng có thể được phát hiện bởi sysmon event id 11.

![img-10.png](images/img-10.png)
*Hình: Event 4656 — `reg.exe` xin handle tới registry key `\REGISTRY\MACHINE\SAM` (nguồn: VNPT Cyber Immunity).*

Cơ sở dữ liệu SAM có thể truy xuất được từ registry với quyền administrator, hành vi này sẽ được ghi lại bởi event id 4656 khi thiết lập cấu hình audit cho khóa registry HKLM\SAM.

![img-11.png](images/img-11.png)
*Hình: Event 4656 — tiến trình lạ đọc file SAM từ bản sao Volume Shadow Copy (`\Device\HarddiskVolumeShadowCopy3\...`) — kịch bản HiveNightmare (nguồn: VNPT Cyber Immunity).*

Có một lỗ hổng cho phép tài khoản **thường (không cần admin)** truy xuất dữ liệu SAM/SECURITY/SYSTEM từ **Volume Shadow Copy** — **HiveNightmare (CVE-2021-36934, còn gọi là SeriousSAM)**: do ACL mặc định trên các hive file cho phép user thường đọc, kết hợp shadow copy có sẵn (tạo bởi backup/system restore), attacker trích hive từ shadow copy rồi secretsdump lấy NTLM hash của account local, sau đó PtH leo lên Admin/System. Phát hiện bằng cách cấu hình audit cho tập tin `%SystemRoot%\System32\config\SAM` (event 4656); khắc phục: cài bản vá 8/2021 và xóa shadow copy cũ (`vssadmin delete shadows /all`).

Tham khảo: [Tìm hiểu về kỹ thuật pass the hash | Blog | VNPT Cyber Immunity](https://sec.vnpt.vn/tin-tuc/blog/pth)

## 3.6. Password spray — một password, nhiều username

Ngược với brute force: giữ nguyên một vài password phổ biến, chạy qua nhiều username. Mục tiêu là tránh lockout — một user chỉ bị thử 1–2 lần nên không chạm ngưỡng khóa tài khoản, trong khi tổng số lần thử rất lớn.

- Đường đi: dò danh sách user qua LDAP/Kerberos user enum (`kerbrute userenum`), rồi spray qua Kerberos (4771) hoặc NTLM (4625) — ví dụ `crackmapexec <range> -u users.txt -p '<Mật khẩu>@<Năm>!' --continue-on-success`.
- Password hay đoán theo mùa: cuối năm là `...@2024!`, sau Tết đổi số năm — kẻ tấn công biết điều đó.

**Artifact:**

- 4771/4625 với cùng `Status` (thường `0xC000006A` — sai password) lặp lại trên **nhiều `TargetUserName` khác nhau nhưng cùng một nguồn** (`IpAddress`/`Workstation`).
- `0xC0000064` (user không tồn tại) xen kẽ — dấu hiệu đang dò danh sách user.
- Volume cao trong thời gian ngắn, phân bố đều giữa các user (tránh lockout) — khác brute force dồn vào một user.
- Lockout storm (hàng loạt 4740 account locked) có thể là hệ quả gián tiếp của spray.

**Hardening:**

- Lockout policy cân bằng: đủ chặn brute, không lỏng đến mức spray thoải mái, không gắt đến mức bị lợi dụng DoS.
- Smart lockout theo IP (Entra ID), MFA cho account đặc quyền.
- Alert theo nguồn: N lần 4771/4625 sai từ cùng IP trong X phút, bất kể user nào.
- Honeypot account: bị spray là dương tính tuyệt đối.

## 3.7. Bảng tra nhanh — phần NTLM

| Log / mã | Nghĩa của nó |
| --- | --- |
| 4624, LogonType=3, NTLM | một phiên đăng nhập mạng dùng NTLM — điểm đến của PtH/relay |
| 4624, LogonType=9 | phiên "runas /netonly" hoặc PtH giả lập |
| 4625 | đăng nhập thất bại — spray, sai password; SubStatus cho biết lý do cụ thể |
| 4776 | DC vừa xác thực một credential NTLM — không có bản ghi này nhưng vẫn có 4624 NTLM nghĩa là auth local |
| Sysmon 10 vào `lsass.exe` | một tiến trình vừa đọc bộ nhớ LSASS — hành vi của công cụ dump |
| DC mở kết nối ra ngoài | coercion — DC không tự làm việc này |
| `LmCompatibilityLevel=2` | client đang gửi NTLMv1 — hạ cấp |

# 4. AD authorization — DACL, ACE và chuỗi ACL

Phần 1 đã mô tả cấu trúc security descriptor. Phần này trả lời câu hỏi thực tế hơn: một quyền nhỏ có thể biến thành gì, và chuỗi nào dẫn tới Domain Admin?

## 4.1. Đọc một ACE như đọc một câu

Mỗi ACE là một câu trần thuật đơn giản: *ai* (trustee) *được làm gì* (access mask, hoặc extended right) *trên object này* (Allow/Deny), và quyền đó có truyền xuống các object con không (inheritance).

```
ACE
├── AceType        : Allow / Deny
├── AceFlags       : kế thừa
├── AccessMask     : quyền cụ thể
├── ObjectType     : GUID của property/extended right (nếu có)
└── Trustee SID    : ai được quyền
```

Chỉ cần nắm một quy tắc đọc: nếu `ObjectType` là GUID của extended right thì đó là quyền "đặc biệt" (reset password của ai đó, replicate database...); nếu là GUID của property thì là quyền ghi/đọc một thuộc tính cụ thể (`member`, `servicePrincipalName`, `msDS-KeyCredentialLink`...). Giá trị GUID tương ứng với quyền gì tra được từ schema — bảng ở mục 1.3 có sẵn mấy cái hay gặp.

Về thứ tự đánh giá: explicit deny → explicit allow → inherited deny → inherited allow. Nói đơn giản, một `Deny` đặt đúng chỗ có thể vô hiệu cả `GenericAll`.

## 4.2. Quyền nhỏ nào mở ra gì

Cách suy nghĩ đúng khi đọc danh sách quyền không phải là thuộc lòng, mà là hỏi: *quyền này cho mình làm gì trên object, và việc đó có tự nhân bản được không?*

| Quyền | Cho phép | Vì sao nguy hiểm |
| --- | --- | --- |
| `GenericAll` | toàn quyền object | làm được mọi thứ bên dưới, gộp lại |
| `GenericWrite` | ghi property | set SPN cho ai đó, cấu hình RBCD, gắn KeyCredential |
| `WriteDacl` | sửa DACL | tự cấp thêm quyền cho mình — tự nhân bản |
| `WriteOwner` | đổi owner | owner mặc định được sửa DACL → về vòng trên |
| `ForceChangePassword` | reset password không cần cũ | chiếm trực tiếp account |
| `AddMember` / `AddSelf` | thêm member vào group | tự vào Domain Admins |
| `DCSync` (replication rights) | kéo secret từ DC | kéo hash của cả domain |

`WriteDacl` đáng chú ý nhất trong nhóm "quyền nhỏ" vì nó tự nhân bản:

```
WriteDACL trên object X
  → thêm ACE cho mình: GenericAll trên X
  → hoặc thêm ACE DS-Replication-Get-Changes-All trên domain
  → DCSync
```

Nó không trực tiếp cho password, nhưng cho phép tự cấp quyền — đó là bản chất của mọi leo thang qua ACL. `WriteOwner` cũng tương tự: đổi owner xong thì owner được sửa DACL, quay lại vòng trên.

Một ghi chú thực tế về `ForceChangePassword`: reset xong là đăng nhập được luôn, nhưng thao tác này phá phiên/service đang chạy của user. Trong lab mình dùng nó trên service account hoặc account ít dùng, tránh "gãy" môi trường.

## 4.3. Chuỗi ACL — leo thang từng bước

Mỗi quyền trên là một viên gạch. Một chuỗi điển hình mà BloodHound sẽ vẽ cho thấy cách các viên gạch nhỏ xếp thành đường đi tới Domain Admin:

```
user_a
  │ ForceChangePassword        (a reset được password của b)
  ▼
user_b
  │ GenericWrite (set SPN)     (b bị targeted Kerberoasting, lộ password)
  ▼
user_c
  │ WriteDACL                  (c tự cấp GenericAll)
  ▼
user_d
  │ Self-Membership            (d tự vào group e)
  ▼
group_e (Domain Admins)
  │ GenericAll
  ▼
computer_dc
  │ RBCD / DCSync
  ▼
Domain Admin
```

Không bước nào trong chuỗi là "lỗ hổng". Mỗi bước là một phân quyền mà admin từng cấp — có lẽ cho một service cũ, một team đã giải tán, một tiện ích nào đó. Cộng lại thành domain compromise. Đó là lý do các khuyến nghị phòng thủ của BloodHound/SpecterOps luôn nói về *kiểm kê đường đi* chứ không phải *vá lỗi*: inventory các edge dẫn tới Tier 0, bỏ những đường không cần thiết, giám sát khi nào đường mới xuất hiện, và tiering (tài khoản Tier 0 không đăng nhập máy Tier 2).

> Lưu ý: BloodHound chỉ vẽ những edge nó thu thập được. ACE bị che bởi inheritance, deny ACE hay đường qua group lồng nhau có thể không hiện — không được coi "BloodHound không hiện" là "không tồn tại". Mình luôn đối chiếu `nTSecurityDescriptor` thật khi nghi ngờ.
> 

## 4.4. AdminSDHolder và SDProp — quyền tự động lan

Đây là một cơ chế ít người hiểu đúng, nên mình ghi lại cẩn thận.

AD có một vấn đề thiết kế: nếu admin lỡ đặt một quyền xấu lên object Domain Admins (hoặc một ai đó đặt), object con kế thừa, quét ACL hai lần ba lần cũng khó thấy hết. AD giải quyết bằng một "bản mẫu": object AdminSDHolder giữ security descriptor chuẩn, và một tiến trình trên PDC Emulator (SDProp) chạy định kỳ mỗi giờ, chép DACL của bản mẫu vào mọi object thuộc các nhóm được bảo vệ (Domain Admins, Enterprise Admins, Administrators, các nhóm Operator, krbtgt, Domain Controllers...), đồng thời tắt kế thừa và đánh dấu `adminCount = 1`.

Điểm cần hiểu đúng: AdminSDHolder kiểm soát ACL, không kiểm soát membership. Nó không tự thêm ai vào Domain Admins — nó chỉ bảo đảm mọi object đặc quyền có cùng một "khung quyền".

Tấn công thì nghịch lý một cách đẹp đẽ: cơ chế được thiết kế để *sửa lỗi quyền tự động* lại trở thành cơ chế *lan quyền xấu tự động*:

```
WriteDACL trên AdminSDHolder
  → thêm ACE: controlled_user = GenericAll
  → chờ SDProp chạy chu kỳ (tối đa ~60 phút)
  → controlled_user có GenericAll trên toàn bộ nhóm đặc quyền
  → tự thêm vào Domain Admins, hoặc DCSync
```

Một quyền ghi trên một object lan thành quyền trên toàn bộ nhóm đặc quyền, không cần exploit, không cần code. Cơ chế bảo vệ trở thành cơ chế lan truyền — chỉ khác nhau DACL trong bản mẫu là xấu hay tốt.

Vết để lại: bản ghi thay đổi thuộc tính trên AdminSDHolder (nTSecurityDescriptor bị sửa), rồi là các hậu quả phía sau (thành viên mới vào group, logon lạ). Và vì SDProp chỉ chạy mỗi giờ, persistence này tồn tại qua nhiều lần quét ACL mà admin không để ý — nó "trông như cấu hình chuẩn".

## 4.5. DCSync — chức năng replication

Các Domain Controller phải đồng bộ dữ liệu với nhau — đó là cách AD hoạt động. Khi DC02 cần cập nhật, nó gọi DC01 bằng giao thức replication (DRSUAPI, hàm `DsGetNCChanges`) và hỏi "cho tôi những gì thay đổi". Trong "những gì thay đổi" có password hash — vì một DC mới cũng cần biết hash để xác thực user.

Chuyện DCSync xảy ra là: attacker tự giới thiệu là một DC và gọi đúng hàm đó. Nếu account của attacker có quyền replication (`DS-Replication-Get-Changes` + `DS-Replication-Get-Changes-All` — hai extended right), DC thật trả dữ liệu như thể đang nói chuyện với đồng nghiệp. Không có lỗi nào được khai thác. Giao thức chạy đúng thiết kế. Công cụ chỉ là `secretsdump.py -just-dc` hay `mimikatz lsadump::dcsync`.

Câu hỏi hai là: *sao DC không biết mình đang nói chuyện với một kẻ mạo danh?* Nó biết — nếu ai đó nhìn. Bản ghi truy cập object trên DC cho phép trả lời câu hỏi "ai vừa yêu cầu replicate", và câu trả lời của DCSync rất dễ nhận diện: người yêu cầu replicate là một user thường từ một workstation, trong khi ngày thường chỉ có `DC01$` và `DC02$` làm việc đó với nhau. 

Những sự kiện cần lọc khi truy vết DCSync — event **4662** ("An operation was performed on an object") trên DC, với:

- `Object Server` = `DS`, `Object Type` = `domainDNS` (domain root object);
- `Properties` chứa GUID của quyền replication: `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes), `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes-All) hoặc `89e95b76-444d-4c62-991a-0facbeda640c` (Get-Changes-In-Filtered-Set);
- `Access Mask` = `0x100` (Control Access).

Sau khi lọc ra những sự kiện trên, có thể kiểm tra trường "Account Name". So sánh với một hành vi bình thường trên domain thì trong khi tấn công bằng DCSync, trường này sẽ có giá trị là user thông thường thay vì tên của domain controller.

Trong trường hợp bình thường, các thao tác replication giữa các Domain Controller thường được thực hiện bởi **computer account của DC**, chẳng hạn:

Account Name: DC01$
Account Domain: CONTOSO

![img-12.png](images/img-12.png)
*Hình: Event 4662 trên domain object — Access Mask `0x100`, Properties chứa GUID quyền replication — dấu hiệu DCSync từ account thường (nguồn: VNPT Cyber Immunity).*

Blind spot lớn ở đây: bản ghi "ai vừa truy cập object" chỉ được ghi nếu SACL trên object đó yêu cầu ghi. Nếu SACL trống, bạn thấy hậu quả (password bị đổi, logon lạ) nhưng không thấy hành vi replication nào — động cơ đã chạy và rời đi mà không để dấu ở nơi bạn đang nhìn.

Nếu xác nhận DCSync đã xảy ra: coi như toàn domain đã lộ. Reset `krbtgt` hai lần, reset password các account bị kéo, và điều tra persistence trước khi làm bất cứ việc gì khác — vì thứ kẻ tấn công kéo đi là hash, chúng quay lại mà không cần vào lại network.

## 4.6. SID History và trust

`sIDHistory` là thuộc tính sinh ra cho chuyện di trú: khi chuyển user từ domain cũ sang domain mới, user giữ SID cũ để vẫn truy cập được tài nguyên cũ. Trong PAC (mục 2.8), các SID này nằm ở `ExtraSids` — token của user có thêm quyền từ SID cũ.

Lạm dụng: thêm SID của Domain Admins/Enterprise Admins vào `sIDHistory` của user mình kiểm soát. Từ đó mọi token của user đó mang thêm quyền DA mà không cần vào group nào.

Hàng rào là SID filtering trên trust: khi xác thực đi qua ranh giới domain, những SID không thuộc domain tin cậy sẽ bị loại khỏi token. Nhưng lọc hay không phụ thuộc loại trust — trust trong cùng forest thường không lọc, external trust mặc định lọc. Golden Ticket với `ExtraSids` (ví dụ SID Enterprise Admins của forest root) chỉ đi qua được trust nếu SID filtering không chặn — vì vậy khi attack cross-domain trong lab, mình kiểm tra `TrustAttributes` trước, đừng mò.

Vết để lại: các bản ghi "SID history được thêm/xóa" (4765/4766) và bản ghi thay đổi user. Migration xong nên dọn `sIDHistory` — trong thực tế rất ít domain làm việc này, nên đây là một trong những đường persistence tồn tại lâu nhất.

## 4.7. Bảng tra nhanh — phần ACL

| Log | Nghĩa của nó |
| --- | --- |
| 4662 | có ai đó vừa *truy cập* object AD (đọc/ghi/kéo secret) — chỉ được ghi nếu SACL yêu cầu |
| 5136 | một thuộc tính của object vừa bị *thay đổi* — không cần SACL |
| 4670 | quyền trên object vừa bị thay đổi |
| 4724 | password của một user vừa bị reset |
| 4728/4732/4756 | một user vừa được thêm vào group |
| 4765/4766 | SID history được thêm/xóa |

Thứ tự điều tra quen thuộc: thay đổi (5136) → truy cập (4662) → hậu quả (password reset, thêm member) → sử dụng quyền (logon, ticket). Nếu chỉ có 5136 mà không có 4662 → SACL trống, và đó là câu trả lời cho câu hỏi "vì sao thấy thay đổi mà không thấy ai truy cập".

# 5. ADCS/PKI — chứng chỉ, template và ESC

ADCS biến chứng chỉ thành credential xác thực. Nếu CA cấp cert sai, attacker không cần password hay hash — chỉ cần cert + private key. Phần 2.5 đã đi qua ESC1 + PKINIT; phần này giải thích cấu trúc bên dưới và nối các ESC còn lại thành một bản đồ.

## 5.1. Certificate template — "khuôn" quyết định ai nhận được gì

Khi một user xin cert, CA không quyết định bừa: nó làm theo một template — một object AD quy định hết khuôn của cert sẽ cấp: ai được xin (quyền enroll trong DACL của template), danh tính ghi trong cert là gì (subject/SAN do ai cung cấp), cert dùng để làm gì (EKU), có cần người quản lý duyệt không (approval/RA signature).

Bảng thuộc tính quan trọng của một template:

| Thuộc tính | Quyết định điều gì | Giá trị đáng chú ý |
| --- | --- | --- |
| `nTSecurityDescriptor` | ai được enroll/auto-enroll | GenericAll/WriteDacl/ExtendedRight Enroll cho user thường |
| `msPKI-Certificate-Name-Flag` | subject/SAN do ai cung cấp | `ENROLLEE_SUPPLIES_SUBJECT (0x1)` — điều kiện ESC1 |
| `pKIExtendedKeyUsage` (EKU) | cert dùng để làm gì | Client Authentication, Any Purpose, Certificate Request Agent |
| `msPKI-Enrollment-Flag` | duyệt/publish/autoenroll | cần manager approval, autoenroll |
| `msPKI-RA-Signature` | số chữ ký RA bắt buộc | ≥ 1 — chặn cấp cert tự động |
| `msPKI-Template-Schema-Version` | schema version của template | v1 không autoenroll, v2+ hỗ trợ |
| `msPKI-Certificate-Policy` | issuance policy gắn vào cert | OID gắn group — cơ sở của ESC13 |

Nhưng đừng học thuộc bảng — hãy đọc theo câu chuyện "một request đi qua khuôn":

```
Request của user đi qua template, lần lượt bị hỏi:
1. "Anh có quyền xin không?"           → nTSecurityDescriptor của template
2. "Danh tính trong cert ai quyết định?" → msPKI-Certificate-Name-Flag
3. "Cert này dùng để làm gì?"          → pKIExtendedKeyUsage (EKU)
4. "Có cần ai duyệt không?"            → msPKI-Enrollment-Flag, msPKI-RA-Signature
5. "CA có cho publish khuôn này không?" → cấu hình CA
```

Điều kiện ESC1 nằm gọn trong câu 2 (luồng khai thác đầy đủ đã trình bày ở 2.5): nếu khuôn trả lời "người xin tự quyết định danh tính" (cờ `ENROLLEE_SUPPLIES_SUBJECT`) và câu 3 cho phép dùng cert để xác thực (EKU Client Authentication), thì một user thường xin được cert "là Administrator" — và câu 4, 5 phải không chặn lại.

EKU đáng chú ý: Client Authentication (`1.3.6.1.5.5.7.3.2`) là mục tiêu — cert có EKU này dùng được cho PKINIT; Any Purpose (`2.5.29.37.0`) còn nguy hiểm hơn vì cho mọi mục đích.

## 5.2. Cert được "biến thành" TGT thế nào — PKINIT và mapping

PKINIT là pre-authentication bằng chứng chỉ thay cho password (đã mô tả ở 2.5). Vấn đề của KDC là: nhận được cert hợp lệ do CA ký rồi, cert đó "là" account nào? KDC map theo thứ tự các cách:

- UPN trong SAN — phổ biến nhất, và cũng là chỗ ESC1 khai thác: SAN do người xin tự chọn thì UPN cũng tự chọn.
- SID extension — do CA thêm vào cert, mạnh nhất vì người xin không tự ghi được.
- Subject/issuer DN, SAN DNS — dùng cho computer, yếu hơn.
- `AltSecurityIdentities` — mapping thủ công do admin viết, dễ sai (cơ sở của ESC14).

Cấu hình DC quyết định độ "lỏng" của mapping: `StrongCertificateBindingEnforcement` — 0 là tắt kiểm tra, 2 là yêu cầu binding mạnh. ESC9/ESC10 (mapping lỏng) xoay quanh đúng cấu hình này: cert không có SID extension + binding yếu → cert của user A map sang user B.

## 5.3. ESC4 và ESC7 — khi template/CA nằm trong tay

ESC1 yêu cầu khuôn "sai sẵn". Nhưng nhìn lại chuỗi 5 câu hỏi ở 5.1: khuôn là một object AD, và object AD thì có DACL. Nếu ghi được ACL trên template (ESC4), attacker tự sửa khuôn thành ESC1:

```
WriteDacl/GenericAll trên template
  → tự cấp quyền Enroll cho mình
  → sửa msPKI-Certificate-Name-Flag: bật ENROLLEE_SUPPLIES_SUBJECT
  → khuôn giờ là ESC1 — xin cert với SAN = administrator@domain
```

ESC7 còn cao hơn nữa: có vai trò `ManageCA`/`ManageCertificates` trên CA → duyệt request pending, thậm chí bật tùy chọn `EDITF_ATTRIBUTESUBJECTALTNAME2` (ESC6) — tùy chọn này làm mọi template của CA cho phép SAN tùy ý, tức là biến cả CA thành ESC1.

## 5.4. Bản đồ ESC — quy về ba câu hỏi

| ESC | Điều kiện cốt lõi |
| --- | --- |
| ESC1 | khuôn cho người xin tự ghi SAN + EKU client auth + user thường enroll được |
| ESC2 | khuôn Any Purpose hoặc không EKU |
| ESC3 | EKU Certificate Request Agent — xin cert thay người khác |
| ESC4 | ghi được ACL template → tự sửa thành ESC1 |
| ESC5 | ghi được ACL CA/PKI object |
| ESC6 | CA bật `EDITF_ATTRIBUTESUBJECTALTNAME2` |
| ESC7 | có `ManageCA`/`ManageCertificates` |
| ESC8 | HTTP enrollment + NTLM relay (3.4) |
| ESC9/10 | mapping cert lỏng |
| ESC11 | RPC enrollment cho NTLM relay |
| ESC13 | issuance policy OID gắn group |
| ESC14 | `AltSecurityIdentities` mapping yếu |

> Mình tóm ESC lại thành ba câu hỏi thay vì nhớ 15 tên: ai kiểm soát subject/SAN, ai kiểm soát template/CA, cert được map sang account nào? Mọi ESC đều rơi vào một trong ba câu.
> 

## 5.5. Vết để lại — và vì sao cert là đường persistence tốt

Một case thực tế mà Microsoft MSRC công bố (10/2026) khớp gần như từng bước với lab: hai vụ xâm nhập bắt đầu bằng social engineering + remote access, nhưng tách nhánh ở lớp chứng chỉ — vụ một dùng template dính ESC1 để xin cert của account đặc quyền rồi DCSync; vụ hai dùng PetitPotam ép DC xác thực, relay sang AD CS web enrollment (ESC8), xin cert của `DC$` rồi PKINIT. Microsoft rút ra một nhận xét đáng ghi lại nguyên văn ý: reset password của user hay cài lại máy trạm đầu tiên đều không thu hồi được cert đã cấp, cũng không vô hiệu được ticket đã phát. Cert là một credential sống lâu hơn mọi credential khác trong chuỗi.

Vết để lại trên CA là sạch nhất, vì CA là máy ít khi bị đụng tới:

- Bản ghi "CA vừa nhận request / vừa cấp cert" — xem ai xin (requester), khuôn nào, subject/SAN là gì.
- Đặc biệt: cert hợp lệ do CA ký cho Administrator hoặc DC01$ mà requester là máy lạ — không cần tranh cãi, đây là tín hiệu.
- Trên DC sau đó: một lần xin vé đầu tiên bằng chứng chỉ (PKINIT) cho account đặc quyền, từ IP lạ.
- Trong log IIS (nếu đi đường web enrollment): POST tới `/certsrv/certfnsh.asp`.

# 6. Xác thực dịch vụ — SMB, RPC, MSSQL, RDP, IIS, WinRM

Cùng một credential (ticket hay NT hash) đi được qua nhiều giao thức. Phần này ghi lại cấu trúc xác thực của từng dịch vụ và vì sao cùng một quyền lại mở ra nhiều kiểu tấn công khác nhau.

## 6.1. SMB — share, named pipe và PsExec

SMB là giao thức truy cập file/share, nhưng điều đáng chú ý không phải file — mà là named pipe. Trên share đặc biệt `IPC$` nằm các pipe có tên: `svcctl` (điều khiển service), `samr` (quản lý tài khoản), `lsarpc`, `winreg` (registry), `spoolss` (máy in). Mỗi pipe là một cửa vào một cơ chế của Windows. Cả kỹ thuật Remote Execution trong lab đều đi qua các cửa này.

PsExec là ví dụ kinh điển, và đáng hiểu từng bước thay vì coi nó là hộp đen:

```
1. Kết nối ADMIN$ bằng credential có local admin
2. Copy PSEXESVC.exe vào C:\Windows\
3. Mở pipe svcctl, nói với Windows: "tạo cho tôi một service chạy file này"
4. Service khởi động → process command chạy dưới SYSTEM
5. Dọn service/file
```

Vết để lại ở từng bước: bước 2 là ghi file vào share, bước 3-4 là một service mới được cài đặt — Windows ghi lại sự kiện "service installed" với tên `PSEXESVC` và đường dẫn `C:\Windows\PSEXESVC.exe`, kèm các process con do nó sinh ra. Kết hợp ba vết (share + service + process) là đủ xác nhận.

Câu hỏi mình từng tự hỏi: *SMB signing bật rồi sao PsExec vẫn chạy được?* Vì signing chặn relay, không chặn xác thực hợp lệ. Attacker dùng credential thật (hash hoặc password) thì signing ký bình thường — PsExec chạy đều. Ký giấy xác nhận thì khó giả, nhưng giấy của chính anh ta thì ký thoải mái. (Vì PsExec sử dụng SMB cho mục đích truyền tải và quản trị từ xa, không phải mặc định để khai thác lỗ hổng SMB Signing.)

## 6.2. RPC — cánh cửa sau của Windows

RPC chạy trên hai "lối vào": named pipe qua SMB (port 445) và TCP (endpoint mapper port 135 hỏi trước "interface X ở port nào", rồi nối sang port động). Các interface quan trọng nhất, và chuyện gì có thể làm qua từng cái:

| Interface | Chức năng | Được dùng làm gì trong attack |
| --- | --- | --- |
| `MS-SCMR` | Service Control Manager | tạo service — chính là PsExec |
| `MS-SAMR` | SAM | enumerate user, đổi password |
| `MS-DRSR` | Replication | DCSync |
| `MS-RPRN` | Print Spooler | PrinterBug coercion |
| `MS-EFSRPC` | EFS | PetitPotam coercion |
| `MS-NRPC` | Netlogon | Zerologon (CVE-2020-1472) |

Chỉ mục cuối bảng (coercion, đã nói ở 3.4) là đáng nhớ nhất: PrinterBug/PetitPotam lợi dụng interface mặc định bật trên Windows Server để ép computer account của DC xác thực NTLM ra ngoài. Cũng vì vậy, hardening đơn giản nhất là tắt Print Spooler trên DC — một dịch vụ ít khi cần trên DC mà lại là cửa coercion.

## 6.3. MSSQL — impersonation và xp_cmdshell

MSSQL nhận hai kiểu xác thực: SQL login (password riêng của SQL, gửi qua TDS — cần TLS để không lộ) và Windows auth (SSPI — Kerberos/NTLM). Quyền xếp tầng: Login (server-level) → server role (`sysadmin` là trùm cuối) → Database User → db role.

Câu chuyện tấn công trong MSSQL hầu như luôn xoay quanh một cơ chế: mạo danh context.

```
User có IMPERSONATE trên sa
  → EXECUTE AS LOGIN = 'sa'          (bây giờ tôi là sa)
  → bật xp_cmdshell qua sp_configure  (sa có toàn quyền cấu hình)
  → EXEC xp_cmdshell 'whoami'
  → lệnh chạy dưới token của SQL service account
```

Điểm cần hiểu đúng: `xp_cmdshell` chạy dưới quyền SQL service account, không phải user gọi. Nếu service account có `SeImpersonatePrivilege` (mặc định có trên service), kết hợp các biến thể Potato là leo thang lên SYSTEM gần như chắc chắn. Nghĩa là một quyền `IMPERSONATE` nhỏ trong database → SYSTEM trên server → có thể lên đường tiếp trong domain.

Vết để lại rất rõ vì phá vỡ một nguyên tắc: database server không sinh ra shell. Trong log process sẽ thấy `sqlservr.exe` là cha của `cmd.exe`/`powershell.exe` — process tree này không có lý do tồn tại trong ngày thường, là tín hiệu sạch nhất; kèm PowerShell script block nếu lệnh chạy bằng PowerShell.

## 6.4. RDP — NLA, CredSSP và Credential Manager

RDP xác thực trước khi có session bằng NLA/CredSSP (TLS + SSPI, Kerberos hoặc NTLM). Không có NLA, màn hình logon tiếp cận được từ mạng — NLA vừa giảm bề mặt, vừa cho phép giám sát ai đang xin vào.

Hai chuyện đáng ghi về RDP trong lab:

1. Session hijack: một session đang đăng nhập (để quên không logout) có thể bị chiếm bằng `tscon` chạy dưới SYSTEM — không cần password của user vì session đã xác thực sẵn.
2. Credential Manager: khi user từng RDP tới máy khác và tick "remember", credential nằm trong Credential Manager dạng entry `TERMSRV/<target>`. Sau khi chiếm một máy, liệt kê `cmdkey /list` là việc mình làm gần như theo phản xạ — nó trả lời câu hỏi "user này hay đăng nhập vào đâu".

Vết để lại: logon type 10 (RemoteInteractive) kèm event riêng của Terminal Services cho "ai vừa xác thực RDP"; session hijack thì thấy session reconnect không đi kèm xác thực mới.

## 6.5. IIS — app pool identity và web shell

IIS nhận request qua HTTP.sys, xử lý trong worker process `w3wp.exe`, và process này chạy dưới identity của application pool. Identity đó quyết định web shell nguy hiểm tới đâu: `LocalSystem` thì web shell gần bằng SYSTEM; `ApplicationPoolIdentity` (`IIS AppPool\<name>`) thì quyền thấp hơn, nhưng vẫn đọc web.config (có connection string — tức là credential của database), kết nối DB, và leo thang local.

Web shell chỉ là: tìm chức năng upload không kiểm tra extension/content → đưa file `.aspx` lên → request file đó → `w3wp.exe` thực thi code.

Vết để lại, lại một lần nữa, là process tree: `w3wp.exe` → `cmd.exe`/`powershell.exe`/`csc.exe`. Một web server sinh ra shell là có chuyện. Kèm Sysmon ghi file mới trong `wwwroot`, và log IIS cho thấy POST tới file `.aspx` với User-Agent lạ.

## 6.6. WinRM — PowerShell remoting

WinRM chạy WS-Management trên port 5985 (HTTP) / 5986 (HTTPS), auth bằng `Negotiate` (Kerberos trước, NTLM fallback). Process đích là `wsmprovhost.exe` — thấy process này là biết có remoting, kèm PowerShell logging (4103/4104) ghi lại nội dung script nếu chưa bị tắt.

> Quy tắc nhỏ rút ra từ cả mục này khi đọc log dịch vụ: process tree bất thường đáng tin hơn event đơn lẻ. `w3wp.exe → cmd.exe`, `sqlservr.exe → cmd.exe`, `PSEXESVC → powershell.exe` — service nào sinh ra shell là có chuyện. Vết này cũng khó giả hơn: attacker có thể đổi tên tool, nhưng không đổi được việc process con của ai.
> 

# 7. Credential storage — LSASS, DPAPI, SYSVOL, LAPS

Credential bị lộ ở đâu thì xác thực bị lợi dụng ở đó. Phần này trả lời: credential nằm ở đâu, dạng gì, dùng lại thế nào — tức là "giai đoạn 1" trong cách chia hai giai đoạn của bài Pass the Hash (VNPT): trước khi PtH hay pass-the-ticket, phải có chỗ lấy material.

## 7.1. LSASS, SAM và SECURITY

Ba kho credential trên mỗi máy Windows:

- LSASS (`lsass.exe`) — kho của các phiên đăng nhập đang sống: NT hash, TGT/service ticket, session key. Mỗi lần user đăng nhập, credential được nạp vào đây và xóa khi logout. Đây là lý do mục tiêu số một của mọi công cụ dump (`mimikatz sekurlsa::logonpasswords`, hoặc `procdump` rồi phân tích offline): một lần đọc được là có credential của *mọi ai đang đăng nhập* trên máy.
- SAM — kho hash của local account, một file registry. Chiếm được máy + quyền admin là đọc được, và hash local admin dùng cho PtH nếu các máy dùng chung password.
- SECURITY hive — LSA secrets: password của service (`_SC_<service>`), auto-logon, và cached domain credentials (cho phép đăng nhập domain khi offline — dạng DCC2, crack offline được).

Một provider trong LSASS đáng nhắc riêng: `wdigest` lưu plaintext password nếu cấu hình `UseLogonCredential=1` — mặc định bật trên Windows ≤ 2012. Đây là lý do "vẫn còn plaintext" trên rất nhiều domain cũ.

Vết để lại của hành vi dump: LSASS là process bảo vệ, một tiến trình khác mở nó với quyền đọc là hành vi đặc trưng của công cụ dump — Sysmon ghi lại toàn bộ "tiến trình nào vừa mở tiến trình nào với quyền gì", và đó là tín hiệu sạch nhất. Kèm các file `.dmp` xuất hiện trong thư mục temp nếu attacker dump ra file. Credential Guard cô lập secret khỏi LSASS thường, nhưng không che hết (một số credential delegation vẫn lộ).

## 7.2. DPAPI và Credential Manager

DPAPI là cơ chế Windows dùng để mã hóa các secret của user (password lưu trong browser, credential trong Credential Manager...), bằng một masterkey gắn với user. Câu hỏi bảo mật chỉ có một: masterkey được bảo vệ bằng gì? Bằng password/NT hash của chính user đó. Nghĩa là có hash của user là giải mã được toàn bộ secret của user — attacker không cần biết password.

Về vận hành, chỗ đắt nhất là Credential Manager (`cmdkey /list`): nơi RDP credential dạng `TERMSRV/castelblack` nằm. Bài VNPT về PtH kể đúng câu chuyện này: có hash của admin trên một máy → PtH sang máy khác → dump tiếp → lây lan. Credential Manager là nhiên liệu của chuỗi lây lan đó.

## 7.3. SYSVOL, GPP, script và description

Ba chỗ "password nằm trong file" trên domain:

- GPP cpassword: file XML trong SYSVOL (`Groups.xml`, `Services.xml`, `ScheduledTasks.xml`...) có thể chứa password mã hóa AES-256 — nhưng khóa nằm trong tài liệu MSDN công khai. Ai đọc được SYSVOL (mọi user domain đều đọc được) là giải mã được. `gpp-decrypt` một dòng lệnh là xong. Microsoft vá từ 2014 (không cho đặt password nữa) nhưng các file cũ vẫn nằm đó trong rất nhiều domain.
- Script trong SYSVOL: script startup/logon có thể chứa credential. Kiểu hay gặp: `ConvertTo-SecureString -Key $key` — mà `$key` nằm ngay trong file thì coi như plaintext.
- Description: thuộc tính `description`/`info` của user đôi khi chứa password "tạm" — bất kỳ user nào đọc được object là đọc được password (`ldapsearch`, PowerView). Khó phát hiện vì đây là đọc hợp lệ; LDAP query logging có kiểm soát hoặc honeypot là cách bù.

## 7.4. LAPS

LAPS giải quyết đúng một vấn đề: password reuse của local admin. Nó đặt password ngẫu nhiên riêng cho từng máy, lưu vào thuộc tính của computer object (`ms-Mcs-AdmPwd` bản legacy / `msLAPS-Password` bản mới có cả mã hóa). Vấn đề bảo mật còn lại là ai được đọc password — đó là một extended right trên computer object. Nếu user thường đọc được, user đó có local admin máy đó. Kiểm tra bằng BloodHound hoặc LDAP; vết để lại là bản ghi truy cập object với quyền đọc LAPS (nếu SACL bật) và logon local admin sau đó.

## 7.5. NTDS.dit — database của domain

`ntds.dit` là database AD trên DC (mặc định `%SystemRoot%\NTDS\ntds.dit`) — bên trong là mọi object kèm password hash của toàn domain: tương đương SAM của local nhưng phạm vi là cả domain. File bị khóa bởi ESE nên không copy trực tiếp được khi AD đang chạy; các đường lấy phổ biến:

- `ntdsutil` — công cụ chính chủ: tạo IFM (Install From Media) media chứa cả hash. Đáng lưu ý nhất vì `ntdsutil` là binary signed của Windows — living-off-the-land, không cần drop công cụ lạ.
- `vssadmin`/`diskshadow` — tạo Volume Shadow Copy rồi trích `ntds.dit` + hive `SYSTEM` (cần để giải mã).
- DCSync (4.5) — không đụng tới file, chỉ gọi API replication; "lấy NTDS.dit" mà không chạm file.

**Artifact:** 4688 với `ntdsutil`/`vssadmin`/`diskshadow` chạy trên DC (không có lý do xuất hiện trong ngày thường); event tạo/xóa shadow copy; truy cập file NTDS (nếu SACL bật); kèm sau đó là hoạt động giải mã hoặc DCSync từ nguồn lạ.

**Hardening:** DC là Tier 0 — EDR trên DC, alert mọi thực thi `ntdsutil`/`vssadmin`, không cho user thường logon DC, giám sát truy cập `%SystemRoot%\NTDS`.

# 8. GPO — cấu trúc, quyền và abuse

GPO là cách AD phân phối cấu hình và chạy code trên máy. Một câu quy đổi cần nhớ: quyền sửa GPO ≈ quyền thực thi trên mọi máy mà GPO áp dụng — và nếu GPO link tới domain hay OU chứa DC, thì đó là quyền thực thi trên DC.

## 8.1. Cấu trúc một GPO

GPO gồm hai phần: object AD (`CN={GUID},CN=Policies,CN=System`) và thư mục file trong SYSVOL (`\\domain\SYSVOL\domain\Policies\{GUID}`, do `gPCFileSysPath` trỏ tới). Client định kỳ so versionNumber (trong `GPT.INI`) để biết có cần refresh hay không, rồi đọc và áp dụng — trong đó có các thư mục script chạy khi boot/logon và các Preferences.

## 8.2. Quyền GPO và đường tấn công

| Quyền | Ý nghĩa | Hệ quả |
| --- | --- | --- |
| `GpoApply` | áp dụng GPO | không sửa |
| `GpoEdit` | sửa nội dung | thay đổi cấu hình |
| `GpoEditDeleteModifySecurity` | sửa nội dung + security | nguy hiểm nhất |
| `WriteProperty` trên `gPLink` | sửa link | link GPO độc hại vào OU/domain |
| Write trên SYSVOL | sửa file GPO | thay script/task |

Chuỗi tấn công:

```
1. User có GpoEditDeleteModifySecurity trên GPO X
2. Sửa GPO X: thêm startup script / scheduled task
3. GPO X link tới OU chứa DC (hoặc domain)
4. Chờ refresh (90 phút) hoặc ép gpupdate /force
5. Script chạy SYSTEM trên DC → DCSync
```

Phân biệt hay nhầm: `GpoApply` chỉ cho áp dụng; muốn sửa phải là `GpoEdit` trở lên. BloodHound tách `GenericAll`/`GenericWrite`/`WriteDacl` trên GPO thành các đường riêng — đừng gộp.

> Vì sao GPO abuse khó phát hiện hơn PsExec: toàn bộ là kênh phân phối hợp lệ. Không có service lạ, không có binary lạ — chỉ có một script "chính chủ" mang nội dung xấu. Cách duy nhất là giám sát bản ghi "GPO/object policy vừa bị sửa" + nội dung file SYSVOL.
> 

Vết để lại: bản ghi thay đổi trên GPO object và trên OU/domain (nếu `gPLink` đổi), ghi file vào SYSVOL, rồi trên máy đích là script/task chạy và các process con của nó, kèm log Group Policy processing ghi việc client vừa áp dụng policy.

## 8.3. Câu hỏi kiểm tra — GPO

1. GPO lưu ở đâu trong AD và SYSVOL?
2. `GpoApply` khác `GpoEditDeleteModifySecurity` chỗ nào?
3. Làm sao GPO chạy code SYSTEM trên DC?
4. Vì sao GPO abuse khó phát hiện hơn PsExec?

---

# 9. Ma trận tấn công → artifact → ATT&CK

## 9.1. Bảng tra nhanh (có mapping MITRE ATT&CK)

| # | Kỹ thuật | Vết để lại | ATT&CK |
| --- | --- | --- | --- |
| 1 | AS-REP Roasting | xin vé đầu tiên không pre-auth | T1558.004 |
| 2 | Kerberoasting | xin service ticket RC4 cho SPN user | T1558.003 |
| 3 | Golden Ticket | dùng ticket nhưng không có bản ghi xin vé đầu tiên | T1558.001 |
| 4 | Silver Ticket | logon target nhưng không có bản ghi xin vé | T1558.002 |
| 5 | Overpass-the-Hash | hash → xin vé đầu tiên bằng RC4 | T1550.002 |
| 6 | Pass-the-Ticket | ticket dùng từ IP khác nơi cấp | T1550.003 |
| 7 | DCSync | yêu cầu replicate từ user thường | T1003.006 |
| 8 | NTLM relay / ESC8 | relay tới CA + cert cho DC$ | T1557 / T1649 |
| 9 | Coercion | DC chủ động xác thực ra ngoài | T1187 |
| 10 | Poisoning | trả lời LLMNR/NBT-NS + bắt NetNTLMv2 | T1557.001 |
| 11 | Password spray | đăng nhập thất bại hàng loạt cùng mã lỗi | T1110.003 |
| 12 | RBCD | thuộc tính delegation trên target bị sửa + máy mới join | T1134 |
| 13 | Shadow Credentials | `msDS-KeyCredentialLink` bị sửa + PKINIT | T1098 |
| 14 | ADCS ESC1 | cert cho account đặc quyền từ máy lạ | T1649 |
| 15 | ACL chain | thay đổi DACL + thành viên mới vào group | T1098 / T1134 (theo hiệu ứng, không có technique riêng) |
| 16 | AdminSDHolder | DACL của AdminSDHolder bị sửa | T1098 |
| 17 | SID History | sIDHistory được thêm | T1134.005 |
| 18 | GPO abuse | GPO/SYSVOL bị sửa + script chạy | T1484.001 |
| 19 | PtH | logon NTLM không có vé tương ứng | T1550.002 |
| 20 | PsExec | service lạ + file ghi vào ADMIN$ | T1021.002 / T1569.002 |
| 21 | LSASS dump | process đọc bộ nhớ LSASS | T1003.001 |
| 22 | NTDS.dit | `ntdsutil`/`vssadmin` chạy trên DC | T1003.003 |
| 23 | GPP / SYSVOL credential | đọc file XML/script trong SYSVOL | T1552.001 |
| 24 | MSSQL impersonation | `sqlservr.exe` sinh shell | T1078 |
| 25 | Web shell | `w3wp.exe` sinh shell | T1505.003 |
| 26 | Log clear | nhật ký bảo mật bị xóa | T1070.001 |

> Lưu ý khi dùng bảng này: một vết đơn lẻ hiếm khi đủ để kết luận. Xin vé RC4 có thể là Kerberoasting hoặc chỉ là ứng dụng cũ; cần baseline theo service/tài khoản/IP. Các mapping không có technique riêng (ACL chain, RBCD) được map theo hiệu ứng — nói rõ điều này khi trình bày, đừng khẳng định ID sai.
> 

## 9.2. Cây quyết định "chỉ có một vết"

```
xin vé đầu tiên, không pre-auth        → AS-REP Roasting
xin vé đầu tiên bằng RC4               → Overpass-the-Hash / RC4 downgrade
xin service ticket RC4 cho SPN user    → Kerberoasting
service ticket có TransitedServices    → delegation (constrained/RBCD)
dùng ticket nhưng không có bản ghi xin → Golden Ticket
logon mạng NTLM                        → PtH / relay / NTLM auth
logon trên target, không có bản ghi xin vé → Silver Ticket
service mới + file vào ADMIN$          → PsExec
thuộc tính AD bị sửa                   → nhìn tên thuộc tính: delegation/ACL/GPO
truy cập object có quyền replicate     → DCSync
w3wp/sqlservr sinh shell               → web shell / xp_cmdshell
nhật ký bị xóa                         → evidence tampering
```

---

# 10. Detection engineering

## 10.1. Audit policy ≠ SACL

Audit policy là công tắc cấp "loại sự kiện": "tôi muốn ghi lại mọi lần ai đó truy cập object AD". Bật một lần, áp dụng toàn domain.

SACL là công tắc cấp từng object: chính object này ghi lại truy cập của ai, với quyền gì. SACL nằm trong security descriptor — cùng một cấu trúc với DACL, nhưng ghi "ai làm gì thì log" thay vì "ai được làm gì".

Để có một bản ghi, cả hai công tắc phải bật đồng thời:

| Muốn có bản ghi về... | Cần audit policy... | Và cần... |
| --- | --- | --- |
| ai truy cập object AD (4662) | Directory Service Access | SACL trên object đó |
| ai đọc file/registry (4663) | Object Access | SACL trên file/registry đó |
| thuộc tính nào bị sửa (5136) | Directory Service Changes | (không cần SACL) |
| ai truy cập share (5140/5145) | File Share / Detailed File Share | — |
| process nào chạy (4688) | Process Creation (+ bật command line) | — |

Hệ quả thực tế trong lab, và cũng là câu chuyện của rất nhiều môi trường thật: thấy bản ghi "thuộc tính bị sửa" (5136) mà không thấy bản ghi "ai truy cập" (4662) → SACL trống trên object đó. Với DCSync thì blind spot này nguy hiểm nhất: thấy hậu quả (password bị đổi, logon lạ) nhưng không thấy hành vi replication — động cơ đã chạy và rời đi. Đó là lý do khuyến nghị là bật SACL cho các object Tier 0.

## 10.2. Đọc event trong ngữ cảnh — baseline và correlation

Mọi bảng artifact ở trên đều có chung một điều kiện ngầm: "bất thường so với ngày thường". Không có định nghĩa "ngày thường" thì không có "bất thường" — đó là baseline. Ba chiều baseline tối thiểu:

- **Account × Service:** thường thì ai xin ticket của service nào. 4769 RC4 cho `sql_svc` vào 2 giờ sáng từ máy chưa từng thấy là khác hẳn 4769 RC4 cho chính service đó từ web server chạy nightly job.
- **IP × Host:** nguồn xin vé, nguồn đăng nhập. DCSync bị phát hiện không phải vì 4662 hiếm, mà vì requester là user thường trên workstation thay vì `DC02$`.
- **Thời gian:** tần suất. Kerberoasting là kỹ thuật dựa trên volume: một 4769 RC4 là nhiễu, 50 4769 RC4 cho 50 SPN khác nhau trong 5 phút là campaign.

Correlation ghép nhiều vết thành một câu chuyện. Một số rule dạng AND đáng nhớ:

- 4624 type 3/10 (dùng ticket) mà **không có** 4768/4769 tương ứng trước đó → Golden/Silver Ticket.
- 4769 RC4, `ServiceName` không kết thúc bằng `$`, volume cao theo một source → Kerberoasting.
- 4662 có Properties chứa GUID replication **và** Account Name không phải computer account → DCSync.
- 5136 trên `msDS-AllowedToActOnBehalfOfOtherIdentity` / `msDS-KeyCredentialLink` / `msDS-AllowedToDelegateTo`, **hoặc** 4741 máy mới join trong cùng cửa sổ thời gian → đang dựng delegation attack.
- DC mở kết nối ra ngoài + IIS trên CA nhận NTLM + PKINIT cho `DC$` từ IP lạ → chuỗi coercion → ESC8.

Cách đánh giá thực dụng: rủi ro tăng theo số tín hiệu độc lập trùng thời gian trên cùng host/user — một tín hiệu đơn lẻ là medium, đủ 3–4 tín hiệu là critical.

## 10.3. Log clearing — khi nhật ký biến mất

Người tấn công chuyên nghiệp dọn vết (T1070.001 — Clear Windows Event Logs):

- `wevtutil cl Security` hoặc Clear Log trong Event Viewer → Security log mất toàn bộ, chỉ còn lại Event **1102** ("The audit log was cleared") — event đầu tiên của log mới.
- System log bị xóa → Event **104** ("The System log file was cleared").
- Kèm theo có thể là Sysmon service stop/uninstall và những khoảng trống lớn trong timeline.

Điểm mấu chốt: 1102 là vết *của* hành vi xóa — nó không thể bị xóa theo vì nó nằm trong chính log mới sau khi xóa. Nhìn ở hai chỗ:

1. **Trên máy:** 1102/104 + khoảng trống thời gian bất thường trong timeline + volume log sụt đột ngột.
2. **Ngoài máy:** nếu log được forward về SIEM (WEF/agent), bản gốc vẫn còn ở collector — so sánh "SIEM có, endpoint không có" là bằng chứng tamper rõ ràng.

Hardening: forward log ra ngoài máy gần-realtime (chỉ giữ log trên endpoint là để attacker quyết định mình thấy gì), hạn chế quyền clear log, alert ngay khi 1102/104 xuất hiện.

## 10.4. Checklist detection — lab đủ đệm chưa

Trước khi chạy attack, đi qua checklist này; thiếu một dòng thì artifact tương ứng sẽ không xuất hiện và lab sẽ "không thấy gì" mà không có lỗi nào rõ ràng:

- [ ] Audit policy: Directory Service Access + Directory Service Changes (4662/5136), Logon/Logoff (4624/4625), Kerberos (4768/4769), Account Management, System Events (1102).
- [ ] SACL trên object Tier 0 (domain root, AdminSDHolder, các group đặc quyền, computer object).
- [ ] Sysmon với config ghi ProcessAccess vào lsass, FileCreate `.dmp`, registry SAM, service install.
- [ ] Log forwarding về SIEM (hoặc tối thiểu: ghi rõ log chỉ nằm trên endpoint).
- [ ] Baseline: đã ghi lại một ngày "bình thường" cho 4769/4624/4662 trước khi attack.
- [ ] Với ADCS: bật audit "issue and manage certificates" trên CA (4886/4887) — không bật thì ESC1 không để vết trên CA.

# 11. Tài liệu tham khảo

**Đặc tả & tài liệu gốc**

- RFC 4120 — The Kerberos Network Authentication Service (V5).
- MS-SFU — Service for User to Proxy (S4U2Self/S4U2Proxy, delegation).
- MS-KILE — Kerberos Protocol Extensions.
- Microsoft Learn — Windows Security auditing: 4624, 4662, 4768, 4769, 5136, 4656.
- Microsoft MSRC — Security blog (case study ADCS 10/2026; EPA mặc định cho AD CS trên Windows Server 2025, thông báo 12/2024).

**Nghiên cứu tấn công**

- Elad Shamir — *Wagging the Dog: Abusing Resource-Based Constrained Delegation* (nền tảng RBCD).
- Will Schroeder, Lee Christoperson — *Certified Pre-Owned: Abusing Active Directory Certificate Services* (SpecterOps; nguồn gốc chuỗi ESC).
- SpecterOps — BloodHound / SharpHound.
- The Hacker Recipes — Kerberos, NTLM, ADCS.

**Bài viết tiếng Việt (đã trích trong bài)**

- VNPT Cyber Immunity — [Kỹ thuật Attacking Kerberos: AS-REP Roasting](https://sec.vnpt.vn/tin-tuc/blog/ky-thuat-attacking-kerberos-as-rep-roasting).
- VNPT Cyber Immunity — [Kerberos Unconstrained Delegation Attack trong Active Directory](https://sec.vnpt.vn/tin-tuc/blog/kerberos-unconstrained-delegation-attack).
- VNPT Cyber Immunity — [Tìm hiểu về kỹ thuật Pass the Hash](https://sec.vnpt.vn/tin-tuc/blog/pth).

**Lab & công cụ**

- Orange Cyberdefense — [Game of Active Directory (GOAD)](https://github.com/Orange-Cyberdefense/GOAD) — môi trường lab của bài này.
- Impacket, Rubeus, Certipy, BloodHound, hashcat.

# 12. Phụ lục — thuật ngữ & checklist

### Thuật ngữ

| Thuật ngữ | Nghĩa ngắn |
| --- | --- |
| KDC | Key Distribution Center — dịch vụ cấp vé trên DC, gồm AS + TGS |
| AS / TGS | Authentication Server (cấp TGT) / Ticket-Granting Service (cấp service ticket) |
| TGT / TGS | Ticket Granting Ticket (vé gốc) / service ticket (vé cho một service) |
| PAC | Privilege Attribute Certificate — phần "quyền" đính trong vé, do KDC tạo và ký |
| SPN | Service Principal Name — định danh của một service instance |
| Principal | Mọi thứ được cấp quyền trong AD: user, computer, group, service account |
| SID / RID | Security Identifier / phần cuối định danh object trong domain |
| `sIDHistory` | Thuộc tính chứa SID cũ khi migrate; trong PAC nằm ở `ExtraSids` |
| NT hash | MD4(password) — thứ Windows lưu và dùng cho NTLM/PtH |
| Pre-authentication | Bước client chứng minh mình biết khóa trước khi nhận AS-REP |
| PKINIT | Pre-authentication bằng certificate thay cho password |
| Delegation | Cơ chế cho phép service xin vé thay mặt user |
| RBCD | Resource-Based Constrained Delegation — cấu hình đặt trên object đích |
| Coercion | Ép một máy (thường DC) chủ động xác thực tới attacker (PrinterBug, PetitPotam) |
| Relay | Chuyển tiếp handshake NTLM sang server khác |
| PtH / PtT | Pass the Hash / Pass the Ticket — dùng lại hash/ticket không cần password |
| DCSync | Giả làm DC để kéo database hash qua DRSUAPI |
| DACL / SACL / ACE | Danh sách allow-deny / danh sách audit / một entry trong hai danh sách đó |
| ESC1–ESC14 | Các misconfiguration của AD CS cho phép leo thang qua certificate |
| gMSA | Group Managed Service Account — password 240 ký tự, tự rotate |
| LAPS | Local Administrator Password Solution — password local admin riêng cho từng máy |

### Checklist dựng lab

- [ ] Topology GOAD-Light: 2 DC (2 domain con), 1 workstation, 1 Kali, 1 Splunk.
- [ ] Snapshot trước mỗi phase — rollback nhanh khi phá hỏng môi trường.
- [ ] Audit policy + SACL + Sysmon deploy xong **trước** attack đầu tiên.
- [ ] Kiểm tra log flow: chạy PsExec thử, phải thấy đủ 5140/7045/4688 trên SIEM.
- [ ] Ghi lại baseline một ngày hoạt động bình thường.
- [ ] Sau mỗi attack: đối chiếu artifact với bảng 9.1 — thiếu vết nào thì quay lại kiểm tra audit/SACL trước khi kết luận.
