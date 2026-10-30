# Hack The Box — Writeups

Writeups for a set of Hack The Box machines, each covering the full path from
initial foothold to the root flag. Every machine has its own directory with a
`writeup.md`.

## Machines

| Machine | OS | Attack path |
|---|---|---|
| [Autopilot](autopilot/writeup.md) | Windows / Linux AD | Grommunio Files → Seafile SSRF → Redis route cache RCE → Postfix to root → SOCKS pivot → IMAP NTLM relay → Thunderbird creds → XOR password in `runas.exe` → Domain Admin |
| [BlockSynergy](blocksynergy/writeup.md) | Linux | Blockchain wallet/VIP SSRF → admin command injection → path-traversal SSH key write → FTP backup/restore TOCTOU race to root |
| [Cohort](cohort/writeup.md) | Linux | `/api/validate` SSRF (loopback bypass) → hidden marimo notebook → unauthenticated terminal WebSocket → PackageKit LPE (CVE-2026-41651) |
| [DarkZero](darkzero/writeup.md) | Windows AD | Handlebars AST injection → SSH → Gitea PR authz bypass + template RCE → GodPotato → DCSync → cross-forest golden ticket |
| [DutyBound](dutybound/writeup.md) | Linux (Medium) | Boarding-pass SQLi → PostgreSQL `COPY ... TO PROGRAM` → X11/XTEST into kiosk session → writable duty-rates CSV `eval` to root |
| [Fireflow](fireflow/writeup.md) | Linux / Kubernetes | Langflow public-flow RCE → SSH credential reuse → MCP JWT `alg:none` → Kubernetes `nodes/proxy` → kubelet exec to host root |
| [Garfield](garfield/writeup.md) | Windows AD | `scriptPath` logon-script hijack → ForceChangePassword → RBCD to RODC → RODC golden ticket + KeyList to DC |
| [Layover](layover/writeup.md) | Linux (Season 12) | RDP jump box → open Wi-Fi sniffing → Craft CMS Yii2 behavior-injection RCE → secret decryption → CUPS LPE (CVE-2026-34990) |
| [Management](management/writeup.md) | Linux | OpenAM pre-auth RCE (CVE-2026-33439) → GLPI DB creds → decrypt LDAP password → `rdiff-backup` sudo bypass to root |
| [Nimbus](nimbus/writeup.md) | Linux / AWS | SSRF to instance metadata → temporary AWS creds → unsafe-YAML SQS worker RCE → privileged CodeBuild → `modprobe` host escape |
| [PingPong](pingpong/writeup.md) | Windows (Insane) | Cross-forest gMSA scope abuse → JEA XXE → ADCS → RBCD/MSSQL/GodPotato → DCSync → Administrator certificate |
| [Touch](touch/writeup.md) | Windows | Nexion DeviceHub serial leak → kiosk escape via Edge → MySQL UDF `sys_exec` to SYSTEM |

## Notes

- Target IPs and VPN addresses are specific to each session; replace them with
  your own when reproducing a chain.
- Flags are included in each writeup for reference.
