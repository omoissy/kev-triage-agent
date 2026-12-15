# Riverside Maltings remediation briefs

SYNTHETIC inventory. These briefs are an exercise, not an incident record.


## Load balancer — BIG-IP LTM 15.1.4

# CVE-2022-1388 on Load balancer — BIG-IP LTM 15.1.4

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8563). F5 BIG-IP contains a missing authentication in critical function vulnerability which can allow for remote code execution, creation or deletion of files, or disabling services.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99954 (percentile 0.99973)
- CVSS: 9.8 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.9939 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8563 = 0.60*exploit + 0.40*impact
- Match: f5:big-ip_local_traffic_manager version 15.1.4 is inside the NVD range (>= 15.1.0, < 15.1.5.1)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: f5:big-ip_local_traffic_manager version 15.1.4 is inside the NVD range (>= 15.1.0, < 15.1.5.1)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Domain controller — Windows Server 2019

# CVE-2021-34527 on Domain controller — Windows Server 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8082). Microsoft Windows Print Spooler contains an unspecified vulnerability due to the Windows Print Spooler service improperly performing privileged file operations. Successful exploitation allows an attacker to perform remote code execution with SYSTEM privileges. The vulnerability is also known under the moniker of PrintNightmare.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99792 (percentile 0.99956)
- CVSS: 8.8 (3.1)
- Asset: criticality critical, exposure corporate, safety none
- Exploit 0.9636 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8082 = 0.60*exploit + 0.40*impact
- Match: microsoft:windows_server_2019 version 10.0.17763.1500 is inside the NVD range (< 10.0.17763.2029)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:windows_server_2019 version 10.0.17763.1500 is inside the NVD range (< 10.0.17763.2029)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2022-30190 on Domain controller — Windows Server 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7886). A remote code execution vulnerability exists when MSDT is called using the URL protocol from a calling application such as Word. An attacker who successfully exploits this vulnerability can run code with the privileges of the calling application.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.98494 (percentile 0.99919)
- CVSS: 7.8 (3.1)
- Asset: criticality critical, exposure corporate, safety none
- Exploit 0.931 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7886 = 0.60*exploit + 0.40*impact
- Match: microsoft:windows_server_2019 version 10.0.17763.1500 is inside the NVD range (< 10.0.17763.3046)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:windows_server_2019 version 10.0.17763.1500 is inside the NVD range (< 10.0.17763.3046)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2020-1472 on Domain controller — Windows Server 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7483). Microsoft's Netlogon Remote Protocol (MS-NRPC) contains a privilege escalation vulnerability when an attacker establishes a vulnerable Netlogon secure channel connection to a domain controller. An attacker who successfully exploits the vulnerability could run a specially crafted application on a device on the network. The vulnerability is also known under the moniker of Zerologon.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99389 (percentile 0.9994)
- CVSS: 5.5 (3.1)
- Asset: criticality critical, exposure corporate, safety none
- Exploit 0.8638 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7483 = 0.60*exploit + 0.40*impact
- Match: microsoft:windows_server_2019 version 10.0.17763.1500 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release

NVD does not name a fixed version for this product. Confirm the vendor advisory before treating a later build as safe.

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:windows_server_2019 version 10.0.17763.1500 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Virtualization — ESXi 8.0

# CVE-2025-22224 on Virtualization — ESXi 8.0

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.7003). VMware ESXi and Workstation contain a time-of-check time-of-use (TOCTOU) race condition vulnerability that leads to an out-of-bounds write. Successful exploitation enables an attacker with local administrative privileges on a virtual machine to execute code as the virtual machine's VMX process running on the host.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.02415 (percentile 0.8468)
- CVSS: 9.3 (3.1)
- Asset: criticality critical, exposure corporate, safety none
- Exploit 0.7838 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7003 = 0.60*exploit + 0.40*impact
- Match: vmware:esxi exact version 8.0

## Action

Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: vmware:esxi exact version 8.0
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2024-37085 on Virtualization — ESXi 8.0

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.6845). VMware ESXi contains an authentication bypass vulnerability. A malicious actor with sufficient Active Directory (AD) permissions can gain full access to an ESXi host that was previously configured to use AD for user management by re-creating the configured AD group ('ESXi Admins' by default) after it was deleted from AD.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.2677 (percentile 0.98075)
- CVSS: 6.8 (3.1)
- Asset: criticality critical, exposure corporate, safety none
- Exploit 0.7575 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.6845 = 0.60*exploit + 0.40*impact
- Match: vmware:esxi exact version 8.0

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: vmware:esxi exact version 8.0
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Mail — Exchange Server 2019

# CVE-2021-34473 on Mail — Exchange Server 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8438). Microsoft Exchange Server contains an unspecified vulnerability that allows for remote code execution.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99999 (percentile 0.99996)
- CVSS: 9.1 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.973 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8438 = 0.60*exploit + 0.40*impact
- Match: microsoft:exchange_server exact version 2019

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:exchange_server exact version 2019
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2021-26855 on Mail — Exchange Server 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8438). Microsoft Exchange Server contains an unspecified vulnerability that allows for remote code execution. This vulnerability is part of the ProxyLogon exploit chain.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99996 (percentile 0.99988)
- CVSS: 9.1 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.973 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8438 = 0.60*exploit + 0.40*impact
- Match: microsoft:exchange_server exact version 2019

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:exchange_server exact version 2019
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2022-41082 on Mail — Exchange Server 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.824). Microsoft Exchange Server contains an unspecified vulnerability that allows for authenticated remote code execution. Dubbed "ProxyNotShell," this vulnerability is chainable with CVE-2022-41040 which allows for the remote code execution.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.9997 (percentile 0.99977)
- CVSS: 8.0 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.9399 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.824 = 0.60*exploit + 0.40*impact
- Match: microsoft:exchange_server exact version 2019

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:exchange_server exact version 2019
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Edge — FortiGate FortiOS 7.2.4

# CVE-2023-27997 on Edge — FortiGate FortiOS 7.2.4

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8405). Fortinet FortiOS and FortiProxy SSL-VPN contain a heap-based buffer overflow vulnerability which can allow an unauthenticated, remote attacker to execute code or commands via specifically crafted requests.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.8675 (percentile 0.99741)
- CVSS: 9.8 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.9675 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8405 = 0.60*exploit + 0.40*impact
- Match: fortinet:fortios version 7.2.4 is inside the NVD range (>= 7.2.0, <= 7.2.4)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: fortinet:fortios version 7.2.4 is inside the NVD range (>= 7.2.0, <= 7.2.4)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2024-21762 on Edge — FortiGate FortiOS 7.2.4

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8392). Fortinet FortiOS contains an out-of-bound write vulnerability that allows a remote unauthenticated attacker to execute code or commands via specially crafted HTTP requests.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.8567 (percentile 0.99725)
- CVSS: 9.8 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.9653 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8392 = 0.60*exploit + 0.40*impact
- Match: fortinet:fortios version 7.2.4 is inside the NVD range (>= 7.2.0, < 7.2.7)

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: fortinet:fortios version 7.2.4 is inside the NVD range (>= 7.2.0, < 7.2.7)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Core — Cisco IOS XE 17.9.3

# CVE-2023-20198 on Core — Cisco IOS XE 17.9.3

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8597). Cisco IOS XE Web UI contains a privilege escalation vulnerability in the web user interface that could allow a remote, unauthenticated attacker to create an account with privilege level 15 access. The attacker can then use that account to gain control of the affected device.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.99781 (percentile 0.99954)
- CVSS: 10.0 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.9996 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8597 = 0.60*exploit + 0.40*impact
- Match: cisco:ios_xe version 17.9.3 is inside the NVD range (>= 17.9, < 17.9.4a)

## Action

Verify that instances of Cisco IOS XE Web UI are in compliance with BOD 23-02 and apply mitigations per vendor instructions. For affected products (Cisco IOS XE Web UI exposed to the internet or to untrusted networks), follow vendor instructions to determine if a system may have been compromised and immediately report positive findings to CISA.

## Checks

- Confirm the installed version against the match: cisco:ios_xe version 17.9.3 is inside the NVD range (>= 17.9, < 17.9.4a)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2023-20273 on Core — Cisco IOS XE 17.9.3

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8011). Cisco IOS XE contains a command injection vulnerability in the web user interface. When chained with CVE-2023-20198, the attacker can leverage the new local user to elevate privilege to root and write the implant to the file system. Cisco identified CVE-2023-20273 as the vulnerability exploited to deploy the implant. CVE-2021-1435, previously associated with the exploitation events, is no longer believed to be related to this activity.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.92938 (percentile 0.99831)
- CVSS: 7.2 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.9019 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8011 = 0.60*exploit + 0.40*impact
- Match: cisco:ios_xe exact version 17.9.3

## Action

Verify that instances of Cisco IOS XE Web UI are in compliance with BOD 23-02 and apply mitigations per vendor instructions. For affected products (Cisco IOS XE Web UI exposed to the internet or to untrusted networks), follow vendor instructions to determine if a system may have been compromised and immediately report positive findings to CISA.

## Checks

- Confirm the installed version against the match: cisco:ios_xe exact version 17.9.3
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## VPN — Ivanti Connect Secure 22.4

# CVE-2024-21887 on VPN — Ivanti Connect Secure 22.4

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8438). Ivanti Connect Secure (ICS, formerly known as Pulse Connect Secure) and Ivanti Policy Secure contain a command injection vulnerability in the web components of these products, which can allow an authenticated administrator to send crafted requests to execute code on affected appliances. This vulnerability can be leveraged in conjunction with CVE-2023-46805, an authenticated bypass issue.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99999 (percentile 0.99999)
- CVSS: 9.1 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.973 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8438 = 0.60*exploit + 0.40*impact
- Match: ivanti:connect_secure exact version 22.4

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: ivanti:connect_secure exact version 22.4
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2023-46805 on VPN — Ivanti Connect Secure 22.4

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8276). Ivanti Connect Secure (ICS, formerly known as Pulse Connect Secure) and Ivanti Policy Secure gateways contain an authentication bypass vulnerability in the web component that allows an attacker to access restricted resources by bypassing control checks. This vulnerability can be leveraged in conjunction with CVE-2024-21887, a command injection vulnerability.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99984 (percentile 0.99981)
- CVSS: 8.2 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.946 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8276 = 0.60*exploit + 0.40*impact
- Match: ivanti:connect_secure exact version 22.4

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: ivanti:connect_secure exact version 22.4
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## File transfer — MOVEit Transfer 2023.0.1

# CVE-2023-34362 on File transfer — MOVEit Transfer 2023.0.1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8163). Progress MOVEit Transfer contains a SQL injection vulnerability that could allow an unauthenticated attacker to gain unauthorized access to MOVEit Transfer's database. Depending on the database engine being used (MySQL, Microsoft SQL Server, or Azure SQL), an attacker may be able to infer information about the structure and contents of the database in addition to executing SQL statements that alter or delete database elements.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99934 (percentile 0.9997)
- CVSS: 9.8 (3.1)
- Asset: criticality high, exposure external, safety none
- Exploit 0.9939 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.55 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8163 = 0.60*exploit + 0.40*impact
- Match: progress:moveit_transfer version 2023.0.1 is inside the NVD range (>= 2023.0.0, < 2023.0.2)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: progress:moveit_transfer version 2023.0.1 is inside the NVD range (>= 2023.0.0, < 2023.0.2)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Remote access — NetScaler ADC 13.1-37.100

# CVE-2023-4966 on Remote access — NetScaler ADC 13.1-37.100

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8492). Citrix NetScaler ADC and NetScaler Gateway contain a buffer overflow vulnerability that allows for sensitive information disclosure when configured as a Gateway (VPN virtual server, ICA Proxy, CVPN, RDP Proxy) or AAA virtual server.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99999 (percentile 0.99997)
- CVSS: 9.4 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.982 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8492 = 0.60*exploit + 0.40*impact
- Match: citrix:netscaler_application_delivery_controller version 13.1-37.100 is inside the NVD range (>= 13.1, < 13.1-37.164)

## Action

Apply mitigations and kill all active and persistent sessions per vendor instructions [https://www.netscaler.com/blog/news/cve-2023-4966-critical-security-update-now-available-for-netscaler-adc-and-netscaler-gateway/] OR discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: citrix:netscaler_application_delivery_controller version 13.1-37.100 is inside the NVD range (>= 13.1, < 13.1-37.164)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Lab appliance — OpenSSL 1.0.1f

# CVE-2014-0160 on Lab appliance — OpenSSL 1.0.1f

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.61). The TLS and DTLS implementations in OpenSSL do not properly handle Heartbeat Extension packets, which allows remote attackers to obtain sensitive information.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.99999 (percentile 0.99997)
- CVSS: 7.5 (3.1)
- Asset: criticality low, exposure isolated, safety none
- Exploit 0.925 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.1375 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.61 = 0.60*exploit + 0.40*impact
- Match: openssl:openssl version 1.0.1f is inside the NVD range (>= 1.0.1, < 1.0.1g)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: openssl:openssl version 1.0.1f is inside the NVD range (>= 1.0.1, < 1.0.1g)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Edge — PAN-OS 10.2.3

# CVE-2024-3400 on Edge — PAN-OS 10.2.3

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.86). Palo Alto Networks PAN-OS GlobalProtect feature contains a command injection vulnerability that allows an unauthenticated attacker to execute commands with root privileges on the firewall.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99999 (percentile 1.0)
- CVSS: 10.0 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 1.0 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.86 = 0.60*exploit + 0.40*impact
- Match: paloaltonetworks:pan-os exact version 10.2.3

## Action

Apply mitigations per vendor instructions as they become available. Otherwise, users with vulnerable versions of affected devices should enable Threat Prevention IDs available from the vendor. See the vendor bulletin for more details and a patch release schedule.

## Checks

- Confirm the installed version against the match: paloaltonetworks:pan-os exact version 10.2.3
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2024-0012 on Edge — PAN-OS 10.2.3

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8562). Palo Alto Networks PAN-OS contains an authentication bypass vulnerability in the web-based management interface for several PAN-OS products, including firewalls and VPN concentrators.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99836 (percentile 0.9996)
- CVSS: 9.8 (3.1)
- Asset: criticality critical, exposure external, safety none
- Exploit 0.9937 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8562 = 0.60*exploit + 0.40*impact
- Match: paloaltonetworks:pan-os exact version 10.2.3

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable. Additionally, management interface for affected devices should not be exposed to untrusted networks, including the internet.

## Checks

- Confirm the installed version against the match: paloaltonetworks:pan-os exact version 10.2.3
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Intranet — SharePoint Server 2019

# CVE-2025-53770 on Intranet — SharePoint Server 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7864). Microsoft SharePoint Server on-premises contains a deserialization of untrusted data vulnerability that could allow an unauthorized attacker to execute code over a network. This vulnerability could be chained with CVE-2025-53771. CVE-2025-53770 is a patch bypass for CVE-2025-49704, and the updates for CVE-2025-53770 include more robust protection than those for CVE-2025-49704.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99999 (percentile 0.99993)
- CVSS: 9.8 (3.1)
- Asset: criticality high, exposure corporate, safety none
- Exploit 0.994 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.475 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7864 = 0.60*exploit + 0.40*impact
- Match: microsoft:sharepoint_server exact version 2019

## Action

Disconnect public-facing versions of SharePoint Server that have reached their end-of-life (EOL) or end-of-service (EOS) to include SharePoint Server 2013 and earlier versions. For supported versions, please follow the mitigations according to CISA (URL listed below in Notes) and vendor instructions (URL listed below in Notes). Adhere to the applicable BOD 22-01 guidance for cloud services or discontinue use of the product if mitigations are not available.

## Checks

- Confirm the installed version against the match: microsoft:sharepoint_server exact version 2019
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2023-29357 on Intranet — SharePoint Server 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7864). Microsoft SharePoint Server contains an unspecified vulnerability that allows an unauthenticated attacker, who has gained access to spoofed JWT authentication tokens, to use them for executing a network attack. This attack bypasses authentication, enabling the attacker to gain administrator privileges.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.9999 (percentile 0.99984)
- CVSS: 9.8 (3.1)
- Asset: criticality high, exposure corporate, safety none
- Exploit 0.994 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.475 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7864 = 0.60*exploit + 0.40*impact
- Match: microsoft:sharepoint_server exact version 2019

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: microsoft:sharepoint_server exact version 2019
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Batch reporting — SQL Server 2016

# CVE-2020-0618 on Batch reporting — SQL Server 2016

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7673). Microsoft SQL Server Reporting Services contains a deserialization vulnerability when handling page requests incorrectly. An authenticated attacker can exploit this vulnerability to execute code in the context of the Report Server service account.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99046 (percentile 0.99931)
- CVSS: 8.8 (3.1)
- Asset: criticality high, exposure corporate, safety none
- Exploit 0.9621 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.475 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7673 = 0.60*exploit + 0.40*impact
- Match: microsoft:sql_server exact version 2016

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: microsoft:sql_server exact version 2016
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Middleware — Tomcat 9.0.30 with Log4j 2.14.1

# CVE-2021-44228 on Middleware — Tomcat 9.0.30 with Log4j 2.14.1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.75). Apache Log4j2 contains a vulnerability where JNDI features do not protect against attacker-controlled JNDI-related endpoints, allowing for remote code execution.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99999 (percentile 1.0)
- CVSS: 10.0 (3.1)
- Asset: criticality medium, exposure corporate, safety none
- Exploit 1.0 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.375 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.75 = 0.60*exploit + 0.40*impact
- Match: apache:log4j version 2.14.1 is inside the NVD range (>= 2.13.0, < 2.15.0)

## Action

For all affected software assets for which updates exist, the only acceptable remediation actions are: 1) Apply updates; OR 2) remove affected assets from agency networks. Temporary mitigations using one of the measures provided at https://www.cisa.gov/uscert/ed-22-02-apache-log4j-recommended-mitigation-measures are only acceptable until updates are available.

## Checks

- Confirm the installed version against the match: apache:log4j version 2.14.1 is inside the NVD range (>= 2.13.0, < 2.15.0)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2025-24813 on Middleware — Tomcat 9.0.30 with Log4j 2.14.1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7463). Apache Tomcat contains a path equivalence vulnerability that allows a remote attacker to execute code, disclose information, or inject malicious content via a partial PUT request. This vulnerability can be chained with CVE‑2026‑34486.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.99942 (percentile 0.99972)
- CVSS: 9.8 (3.1)
- Asset: criticality medium, exposure corporate, safety none
- Exploit 0.9939 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.375 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7463 = 0.60*exploit + 0.40*impact
- Match: apache:tomcat version 9.0.30 is inside the NVD range (< 9.0.99)

## Action

Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: apache:tomcat version 9.0.30 is inside the NVD range (< 9.0.99)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2020-1938 on Middleware — Tomcat 9.0.30 with Log4j 2.14.1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7454). Apache Tomcat treats Apache JServ Protocol (AJP) connections as having higher trust than, for example, a similar HTTP connection. If such connections are available to an attacker, they can be exploited.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.99184 (percentile 0.99934)
- CVSS: 9.8 (3.1)
- Asset: criticality medium, exposure corporate, safety none
- Exploit 0.9924 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.375 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7454 = 0.60*exploit + 0.40*impact
- Match: apache:tomcat version 9.0.30 is inside the NVD range (>= 9.0.0, < 9.0.31)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: apache:tomcat version 9.0.30 is inside the NVD range (>= 9.0.0, < 9.0.31)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2021-45046 on Middleware — Tomcat 9.0.30 with Log4j 2.14.1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.732). Apache Log4j2 contains a deserialization of untrusted data vulnerability due to the incomplete fix of CVE-2021-44228, where the Thread Context Lookup Pattern is vulnerable to remote code execution in certain non-default configurations.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99978 (percentile 0.99978)
- CVSS: 9.0 (3.1)
- Asset: criticality medium, exposure corporate, safety none
- Exploit 0.97 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.375 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.732 = 0.60*exploit + 0.40*impact
- Match: apache:log4j version 2.14.1 is inside the NVD range (>= 2.13.0, < 2.16.0)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: apache:log4j version 2.14.1 is inside the NVD range (>= 2.13.0, < 2.16.0)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Virtualization — vCenter Server 7.0

# CVE-2021-21985 on Virtualization — vCenter Server 7.0

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8264). VMware vSphere Client contains an improper input validation vulnerability in the Virtual SAN Health Check plug-in, which is enabled by default in vCenter Server, which allows for remote code execution.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99999 (percentile 0.99992)
- CVSS: 9.8 (3.1)
- Asset: criticality critical, exposure corporate, safety none
- Exploit 0.994 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8264 = 0.60*exploit + 0.40*impact
- Match: vmware:vcenter_server exact version 7.0

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: vmware:vcenter_server exact version 7.0
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2023-34048 on Virtualization — vCenter Server 7.0

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8255). VMware vCenter Server contains an out-of-bounds write vulnerability in the implementation of the DCERPC protocol that allows an attacker to conduct remote code execution.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.99234 (percentile 0.99937)
- CVSS: 9.8 (3.1)
- Asset: criticality critical, exposure corporate, safety none
- Exploit 0.9925 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8255 = 0.60*exploit + 0.40*impact
- Match: vmware:vcenter_server exact version 7.0

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: vmware:vcenter_server exact version 7.0
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2024-38812 on Virtualization — vCenter Server 7.0

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7719). VMware vCenter Server contains a heap-based buffer overflow vulnerability in the implementation of the DCERPC protocol. This vulnerability could allow an attacker with network access to the vCenter Server to execute remote code by sending a specially crafted packet.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.54571 (percentile 0.99038)
- CVSS: 9.8 (3.1)
- Asset: criticality critical, exposure corporate, safety none
- Exploit 0.9031 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7719 = 0.60*exploit + 0.40*impact
- Match: vmware:vcenter_server exact version 7.0

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: vmware:vcenter_server exact version 7.0
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Corporate workstation — Windows 10 22H2, Chrome, Office 2019

# CVE-2023-23397 on Corporate workstation — Windows 10 22H2, Chrome, Office 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.778). Microsoft Office Outlook contains a privilege escalation vulnerability that allows for a NTLM Relay attack against another service to authenticate as the user.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.97159 (percentile 0.99892)
- CVSS: 9.8 (3.1)
- Asset: criticality medium, exposure corporate, safety low
- Exploit 0.9883 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.4625 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.778 = 0.60*exploit + 0.40*impact
- Match: microsoft:office exact version 2019

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:office exact version 2019
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.

# CVE-2023-4863 on Corporate workstation — Windows 10 22H2, Chrome, Office 2019

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7634). Google Chromium WebP contains a heap-based buffer overflow vulnerability that allows a remote attacker to perform an out-of-bounds memory write via a crafted HTML page. This vulnerability can affect applications that use the WebP Codec.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.99979 (percentile 0.99979)
- CVSS: 8.8 (3.1)
- Asset: criticality medium, exposure corporate, safety low
- Exploit 0.964 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.4625 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7634 = 0.60*exploit + 0.40*impact
- Match: google:chrome version 114.0.5735.198 is inside the NVD range (< 116.0.5845.187)

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: google:chrome version 114.0.5735.198 is inside the NVD range (< 116.0.5845.187)
- Schedule the change through the normal IT window.
- Re-score after the change. This brief does not verify reachability.


## Brewhouse — ControlLogix 5580

# CVE-2022-1161 on Brewhouse — ControlLogix 5580

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.5313). An attacker with the ability to modify a user program may change user program code on some ControlLogix, CompactLogix, and GuardLogix Control systems. Studio 5000 Logix Designer writes user-readable program code to a separate location than the executed compiled code, allowing an attacker to change one and not the other.

## Why this priority

- KEV: no
- EPSS: 0.05213 (percentile 0.9272)
- CVSS: 10.0 (3.1)
- Asset: criticality critical, exposure plant, safety severe
- Exploit 0.3104 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.8625 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.5313 = 0.60*exploit + 0.40*impact
- Match: rockwellautomation:controllogix_5580_firmware version 33.011 matches because NVD lists this product with version '*' and no range, so the record does not name a fixed release

NVD does not name a fixed version for this product. Confirm the vendor advisory before treating a later build as safe.

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: rockwellautomation:controllogix_5580_firmware version 33.011 matches because NVD lists this product with version '*' and no range, so the record does not name a fixed release
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Cell A — SIMATIC CP 1543-1

# CVE-2016-8562 on Cell A — SIMATIC CP 1543-1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.7093). An improper privilege management vulnerability exists within the Siemens SIMATIC Communication Processor (CP) that allows a privileged attacker to remotely cause a denial of service.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.0361 (percentile 0.89836)
- CVSS: 7.5 (3.1)
- Asset: criticality high, exposure plant, safety high
- Exploit 0.7322 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.675 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7093 = 0.60*exploit + 0.40*impact
- Match: siemens:simatic_cp_1543-1_firmware version 2.0.14 is inside the NVD range (< 2.0.28)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: siemens:simatic_cp_1543-1_firmware version 2.0.14 is inside the NVD range (< 2.0.28)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Brewhouse — 1756-EN2T series C

# CVE-2023-3595 on Brewhouse — 1756-EN2T series C

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.528). Where this vulnerability exists in the Rockwell Automation 1756 EN2* and 1756 EN3* ControlLogix communication products, it could allow a malicious user to perform remote code execution with persistence on the target system through maliciously crafted CIP messages. This includes the ability to modify, deny, and exfiltrate data passing through the device.

## Why this priority

- KEV: no
- EPSS: 0.05526 (percentile 0.93027)
- CVSS: 9.8 (3.1)
- Asset: criticality critical, exposure plant, safety severe
- Exploit 0.3051 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.8625 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.528 = 0.60*exploit + 0.40*impact
- Match: rockwellautomation:1756-en2t_series_c_firmware version 11.001 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release

NVD does not name a fixed version for this product. Confirm the vendor advisory before treating a later build as safe.

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: rockwellautomation:1756-en2t_series_c_firmware version 11.001 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Controls engineering workstation — Studio 5000

# CVE-2021-22681 on Controls engineering workstation — Studio 5000

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8128). Multiple Rockwell products contain an insufficient protected credentials vulnerability. Studio 5000 Logix Designer software may allow a key to be discovered. This key is used to verify Logix controllers are communicating with Rockwell Automation design software. If successfully exploited, this vulnerability could allow an unauthorized application to connect with Logix controllers. To leverage this vulnerability, an unauthorized user would require network access to the controller.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.6363 (percentile 0.99233)
- CVSS: 9.8 (3.1)
- Asset: criticality high, exposure corporate, safety medium
- Exploit 0.9213 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8128 = 0.60*exploit + 0.40*impact
- Match: rockwellautomation:studio_5000_logix_designer version 33.0 is inside the NVD range (>= 21.0)

## Action

Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: rockwellautomation:studio_5000_logix_designer version 33.0 is inside the NVD range (>= 21.0)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Process DCS — Experion PKS R400.5

# CVE-2014-9187 on Process DCS — Experion PKS R400.5

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.5257). Multiple heap-based buffer overflow vulnerabilities exist in Honeywell Experion PKS all versions prior to R400.6, all versions prior to R410.6, and all versions prior to R430.2 modules, which could lead to possible remote code execution or denial of service. Honeywell strongly encourages and recommends all customers running unsupported versions of EKPS prior to R400 to upgrade to a supported version.

## Why this priority

- KEV: no
- EPSS: 0.03622 (percentile 0.89867)
- CVSS: 9.8 (3.0)
- Asset: criticality critical, exposure plant, safety severe
- Exploit 0.3012 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.8625 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.5257 = 0.60*exploit + 0.40*impact
- Match: honeywell:experion_process_knowledge_system version r400.5 is inside the NVD range (>= r400, < r400.6)

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: honeywell:experion_process_knowledge_system version r400.5 is inside the NVD range (>= r400, < r400.6)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.

# CVE-2016-8344 on Process DCS — Experion PKS R400.5

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **medium** (risk 0.4135). An issue was discovered in Honeywell Experion Process Knowledge System (PKS) platform: Experion PKS, Release 3xx and prior, Experion PKS, Release 400, Experion PKS, Release 410, Experion PKS, Release 430, and Experion PKS, Release 431. Experion PKS does not properly validate input. By sending a specially crafted packet, an attacker could cause the process to terminate. A successful exploit would prevent firmware uploads to the Series-C devices.

## Why this priority

- KEV: no
- EPSS: 0.01546 (percentile 0.75861)
- CVSS: 3.7 (3.0)
- Asset: criticality critical, exposure plant, safety severe
- Exploit 0.1141 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.8625 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.4135 = 0.60*exploit + 0.40*impact
- Match: honeywell:experion_process_knowledge_system version r400.5 is inside the NVD range (<= 411)

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: honeywell:experion_process_knowledge_system version r400.5 is inside the NVD range (<= 411)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Line HMI — FactoryTalk View SE

# CVE-2020-12029 on Line HMI — FactoryTalk View SE

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **medium** (risk 0.4765). All versions of FactoryTalk View SE do not properly validate input of filenames within a project directory. A remote, unauthenticated attacker may be able to execute a crafted file on a remote endpoint that may result in remote code execution (RCE). Rockwell Automation recommends applying patch 1126289. Before installing this patch, the patch rollup dated 06 Apr 2020 or later MUST be applied. 1066644 – Patch Roll-up for CPR9 SRx.

## Why this priority

- KEV: no
- EPSS: 0.45387 (percentile 0.98819)
- CVSS: 9.0 (3.1)
- Asset: criticality high, exposure corporate, safety medium
- Exploit 0.3608 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.65 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.4765 = 0.60*exploit + 0.40*impact
- Match: rockwellautomation:factorytalk_view version 12.0 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release

NVD does not name a fixed version for this product. Confirm the vendor advisory before treating a later build as safe.

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: rockwellautomation:factorytalk_view version 12.0 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Batch SCADA — Ignition Gateway

# CVE-2020-10644 on Batch SCADA — Ignition Gateway

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **medium** (risk 0.4942). The affected product lacks proper validation of user-supplied data, which can result in deserialization of untrusted data on the Ignition 8 Gateway (versions prior to 8.0.10) and Ignition 7 Gateway (versions prior to 7.9.14), allowing an attacker to obtain sensitive information.

## Why this priority

- KEV: no
- EPSS: 0.20208 (percentile 0.97535)
- CVSS: 7.5 (3.1)
- Asset: criticality critical, exposure corporate, safety high
- Exploit 0.2654 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.8375 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.4942 = 0.60*exploit + 0.40*impact
- Match: inductiveautomation:ignition_gateway version 8.0.8 is inside the NVD range (>= 8.0, < 8.0.10)

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: inductiveautomation:ignition_gateway version 8.0.8 is inside the NVD range (>= 8.0, < 8.0.10)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Packaging — Modicon M340 BMXP3420302

# CVE-2018-7241 on Packaging — Modicon M340 BMXP3420302

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.5258). Hard coded accounts exist in Schneider Electric's Modicon Premium, Modicon Quantum, Modicon M340, and BMXNOR0200 controllers in all versions of the communication modules.

## Why this priority

- KEV: no
- EPSS: 0.03697 (percentile 0.90075)
- CVSS: 9.8 (3.0)
- Asset: criticality critical, exposure plant, safety severe
- Exploit 0.3014 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.8625 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.5258 = 0.60*exploit + 0.40*impact
- Match: schneider-electric:modicon_m340_bmxp3420302_firmware version 3.40 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release

NVD does not name a fixed version for this product. Confirm the vendor advisory before treating a later build as safe.

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: schneider-electric:modicon_m340_bmxp3420302_firmware version 3.40 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Line 2 panel PC — Windows 7 SP1

# CVE-2019-0708 on Line 2 panel PC — Windows 7 SP1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8664). Microsoft Remote Desktop Services, formerly known as Terminal Service, contains an unspecified vulnerability that allows an unauthenticated attacker to connect to the target system using RDP and send specially crafted requests. Successful exploitation allows for remote code execution. The vulnerability is also known under the moniker of BlueKeep.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.99999 (percentile 0.99999)
- CVSS: 9.8 (3.1)
- Asset: criticality high, exposure plant, safety high
- Exploit 0.994 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.675 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8664 = 0.60*exploit + 0.40*impact
- Match: microsoft:windows_7 version sp1 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release

NVD does not name a fixed version for this product. Confirm the vendor advisory before treating a later build as safe.

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:windows_7 version sp1 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.

# CVE-2017-0144 on Line 2 panel PC — Windows 7 SP1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8475). The SMBv1 server in multiple Microsoft Windows versions allows remote attackers to execute arbitrary code via crafted packets.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.9923 (percentile 0.99936)
- CVSS: 8.8 (3.1)
- Asset: criticality high, exposure plant, safety high
- Exploit 0.9625 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.675 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8475 = 0.60*exploit + 0.40*impact
- Match: microsoft:server_message_block exact version 1.0

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:server_message_block exact version 1.0
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.

# CVE-2022-30190 on Line 2 panel PC — Windows 7 SP1

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8286). A remote code execution vulnerability exists when MSDT is called using the URL protocol from a calling application such as Word. An attacker who successfully exploits this vulnerability can run code with the privileges of the calling application.

## Why this priority

- KEV: yes (known ransomware use: Known)
- EPSS: 0.98494 (percentile 0.99919)
- CVSS: 7.8 (3.1)
- Asset: criticality high, exposure plant, safety high
- Exploit 0.931 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.675 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8286 = 0.60*exploit + 0.40*impact
- Match: microsoft:windows_7 version sp1 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release

NVD does not name a fixed version for this product. Confirm the vendor advisory before treating a later build as safe.

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: microsoft:windows_7 version sp1 matches because NVD lists this product with version '-' and no range, so the record does not name a fixed release
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Process historian — PI Server 3.4.370

# CVE-2009-0209 on Process historian — PI Server 3.4.370

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **medium** (risk 0.416). PI Server in OSIsoft PI System before 3.4.380.x does not properly use encryption in the default authentication process, which allows remote attackers to read or modify information in databases via unspecified vectors.

## Why this priority

- KEV: no
- EPSS: 0.00669 (percentile 0.53351)
- CVSS: 6.4 (2.0)
- Asset: criticality critical, exposure corporate, safety medium
- Exploit 0.1933 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.75 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.416 = 0.60*exploit + 0.40*impact
- Match: osisoft:pi_server version 3.4.370 is inside the NVD range (<= 3.4.375.99)

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: osisoft:pi_server version 3.4.370 is inside the NVD range (<= 3.4.375.99)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Packaging cell A — S7-1500 CPU 1518-4

# CVE-2022-38465 on Packaging cell A — S7-1500 CPU 1518-4

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.5127). A vulnerability has been identified in SIMATIC Drive Controller family (All versions < V2.9.2), SIMATIC ET 200SP Open Controller CPU 1515SP PC (incl. SIPLUS variants) (All versions), SIMATIC ET 200SP Open Controller CPU 1515SP PC2 (incl. SIPLUS variants) (All versions < V21.9), SIMATIC S7-1200 CPU family (incl. SIPLUS variants) (All versions < V4.5.0), SIMATIC S7-1500 CPU family (incl. related ET200 CPUs and SIPLUS variants) (All versions < V2.9.2), SIMATIC S7-1500 Software Controller (All versions < V21.9), SIMATIC S7-PLCSIM Advanced (All versions < V4.0), SINUMERIK MC (All versions < V6.21), SINUMERIK ONE (All versions < V6.21). Affected products  protect the built-in global private key in a way that cannot be considered sufficient any longer. The key is used for the legacy protection of confidential configuration data and the legacy PG/PC and HMI communication.

This could allow attackers to discover the private key of a CPU product family by an offline attack against a single CPU of the family. Attackers could then use this knowledge to extract confidential configuration data from projects that are protected by that key or to perform attacks against legacy PG/PC and HMI communication.

## Why this priority

- KEV: no
- EPSS: 0.00241 (percentile 0.1632)
- CVSS: 9.3 (3.1)
- Asset: criticality critical, exposure plant, safety severe
- Exploit 0.2795 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.8625 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.5127 = 0.60*exploit + 0.40*impact
- Match: siemens:simatic_s7-1500_cpu_1518-4_firmware version 2.8.3 is inside the NVD range (< 2.9.2)

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: siemens:simatic_s7-1500_cpu_1518-4_firmware version 2.8.3 is inside the NVD range (< 2.9.2)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Legacy water room — ScadaBR

# CVE-2021-26828 on Legacy water room — ScadaBR

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7356). OpenPLC ScadaBR contains an unrestricted upload of file with dangerous type vulnerability that allows remote authenticated users to upload and execute arbitrary JSP files via view_edit.shtm.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.39356 (percentile 0.98643)
- CVSS: 8.8 (3.1)
- Asset: criticality medium, exposure plant, safety high
- Exploit 0.8427 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7356 = 0.60*exploit + 0.40*impact
- Match: scadabr:scadabr version 1.12.4 is inside the NVD range (<= 1.12.4)

## Action

Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: scadabr:scadabr version 1.12.4 is inside the NVD range (<= 1.12.4)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.

# CVE-2021-26829 on Legacy water room — ScadaBR

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **high** (risk 0.6846). OpenPLC ScadaBR contains a cross-site scripting vulnerability via system_settings.shtm.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.47836 (percentile 0.98881)
- CVSS: 5.4 (3.1)
- Asset: criticality medium, exposure plant, safety high
- Exploit 0.7577 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.575 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.6846 = 0.60*exploit + 0.40*impact
- Match: scadabr:scadabr version 1.12.4 is inside the NVD range (<= 1.12.4)

## Action

Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: scadabr:scadabr version 1.12.4 is inside the NVD range (<= 1.12.4)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## CIP skid — Unitronics Vision1210

# CVE-2023-6448 on CIP skid — Unitronics Vision1210

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.7495). Unitronics Vision Series PLCs and HMIs ship with an insecure default password, which if left unchanged, can allow attackers to execute remote commands.

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.02571 (percentile 0.85682)
- CVSS: 9.8 (3.1)
- Asset: criticality high, exposure plant, safety high
- Exploit 0.7991 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.675 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.7495 = 0.60*exploit + 0.40*impact
- Match: unitronics:vision1210_firmware version 9.8.0 is inside the NVD range (< 12.38)

## Action

Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

## Checks

- Confirm the installed version against the match: unitronics:vision1210_firmware version 9.8.0 is inside the NVD range (< 12.38)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Utilities SCADA — Trihedral VTScada

# CVE-2016-4523 on Utilities SCADA — Trihedral VTScada

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **critical** (risk 0.8074). The WAP interface in Trihedral VTScada (formerly VTS) allows remote attackers to cause a denial-of-service (DoS).

## Why this priority

- KEV: yes (known ransomware use: Unknown)
- EPSS: 0.31167 (percentile 0.9831)
- CVSS: 7.5 (3.1)
- Asset: criticality critical, exposure corporate, safety high
- Exploit 0.7873 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.8375 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.8074 = 0.60*exploit + 0.40*impact
- Match: trihedral:vtscada version 11.2.01 is inside the NVD range (>= 8.0.05, < 11.2.02)

## Action

Apply updates per vendor instructions.

## Checks

- Confirm the installed version against the match: trihedral:vtscada version 11.2.01 is inside the NVD range (>= 8.0.05, < 11.2.02)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.


## Packaging HMI — SIMATIC WinCC OA 3.15

# CVE-2019-10929 on Packaging HMI — SIMATIC WinCC OA 3.15

SYNTHETIC exercise. This is not an incident ticket.

## Summary

Priority **medium** (risk 0.3774). A vulnerability has been identified in SIMATIC CP 1626 (All versions), SIMATIC ET 200SP Open Controller CPU 1515SP PC (incl. SIPLUS variants) (All versions), SIMATIC ET 200SP Open Controller CPU 1515SP PC2 (incl. SIPLUS variants) (All versions < V20.8), SIMATIC HMI Panel (incl. SIPLUS variants) (All versions), SIMATIC NET PC Software V14 (All versions < V14 SP1 Update 14), SIMATIC NET PC Software V15 (All versions), SIMATIC S7-1200 CPU family (incl. SIPLUS variants) (All versions < V4.4.0), SIMATIC S7-1500 CPU family (incl. related ET200 CPUs and SIPLUS variants) (All versions < V2.8.1), SIMATIC S7-1500 Software Controller (All versions < V20.8), SIMATIC S7-PLCSIM Advanced (All versions < V3.0), SIMATIC STEP 7 (TIA Portal) (All versions < V16), SIMATIC WinCC (TIA Portal) (All versions < V16), SIMATIC WinCC OA (All versions < V3.16 P013), SIMATIC WinCC Runtime Advanced (All versions < V16), SIMATIC WinCC Runtime Professional (All versions < V16), TIM 1531 IRC (incl. SIPLUS NET variants) (All versions < V2.1). Affected devices contain a message protection bypass vulnerability due to certain properties in the calculation used for integrity protection. This could allow an attacker in a Man-in-the-Middle position to modify network traffic sent on port 102/tcp to the affected devices.

## Why this priority

- KEV: no
- EPSS: 0.00978 (percentile 0.63347)
- CVSS: 5.9 (3.1)
- Asset: criticality high, exposure plant, safety high
- Exploit 0.179 = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)
- Impact 0.675 = 0.40*criticality + 0.25*exposure + 0.35*safety
- Risk 0.3774 = 0.60*exploit + 0.40*impact
- Match: siemens:simatic_wincc_open_architecture version 3.15 is inside the NVD range (<= 3.15)

## Action

No CISA KEV required action is on this record. Patch or mitigate to the vendor advisory, then confirm the running version is outside the matched NVD range.

## Checks

- Confirm the installed version against the match: siemens:simatic_wincc_open_architecture version 3.15 is inside the NVD range (<= 3.15)
- This is operational technology. Book an operations window. Do not change a safety PLC, DCS, or HMI from this brief alone.
- Re-score after the change. This brief does not verify reachability.
