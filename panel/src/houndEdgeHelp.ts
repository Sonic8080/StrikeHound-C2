// Edge help registry for hound mode. BloodHound shows Abuse, OPSEC and
// References for every relationship; the C2 has no BloodHound backend, so the
// curated tooling and docs links live here and the UI opens them inline.

export type EdgeHelpLink = { name: string; url: string };

export type EdgeHelp = {
  abuse: string;
  opsec?: string;
  tools: EdgeHelpLink[];
  refs: EdgeHelpLink[];
};

const docs = (slug: string) => `https://bloodhound.specterops.io/resources/edges/${slug}`;
const impacket = (script: string) => `https://github.com/fortra/impacket/blob/master/examples/${script}`;

const PV = "https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1";
const BLOODYAD = "https://github.com/CravateRouge/bloodyAD";
const CERTIPY = "https://github.com/ly4k/Certipy";
const CERTIFY = "https://github.com/GhostPack/Certify";
const RUBEUS = "https://github.com/GhostPack/Rubeus";
const MIMIKATZ = "https://github.com/gentilkiwi/mimikatz";
const WHISKER = "https://github.com/eladshamir/Whisker";
const PYWHISKER = "https://github.com/ShutdownRepo/pywhisker";
const TARGETED_KERBEROAST = "https://github.com/ShutdownRepo/targetedKerberoast";
const SHARPGPOABUSE = "https://github.com/FSecureLABS/SharpGPOAbuse";
const PYGPOABUSE = "https://github.com/Hackndo/pyGPOAbuse";
const GPLINK_CMD = "https://learn.microsoft.com/en-us/powershell/module/grouppolicy/set-gplink";
const POWERUPSQL = "https://github.com/NetSPI/PowerUpSQL";
const EVILWINRM = "https://github.com/Hackplayers/evil-winrm";
const NETEXEC = "https://github.com/Pennyw0rth/NetExec";
const FREERDP = "https://www.freerdp.com/";
const GMSADUMPER = "https://github.com/micahvandeusen/gMSADumper";
const LAPSTOOLKIT = "https://github.com/leoloobeek/LAPSToolkit";
const SHARPLAPS = "https://github.com/swisskyrepo/SharpLAPS";
const PETITPOTAM = "https://github.com/topotam/PetitPotam";
const RPCCLIENT = "https://www.samba.org/samba/docs/current/man-html/rpcclient.1.html";
const GODPOTATO = "https://github.com/BeichenDream/GodPotato";
const PRINTSPOOFER = "https://github.com/itm4n/PrintSpoofer";

const link = (name: string, url: string): EdgeHelpLink => ({ name, url });

const HELP: Record<string, EdgeHelp> = {
  GenericAll: {
    abuse:
      "Full control of the object: reset a password, add members, write an SPN or key credential, or rewrite its ACL.",
    opsec:
      "ACL and attribute changes surface as 4662/5136 events and password resets as 4723/4724. Make the minimum change and note every object you touch.",
    tools: [
      link("PowerView", PV),
      link("BloodyAD", BLOODYAD),
      link("impacket dacledit.py", impacket("dacledit.py")),
    ],
    refs: [link("BloodHound reference", docs("generic-all"))],
  },
  GenericWrite: {
    abuse:
      "Write most attributes: set an SPN for kerberoasting, write msDS-KeyCredentialLink for shadow credentials, or change logon scripts and profile paths.",
    opsec:
      "Every attribute write is a 5136 event. SPN writes make the account kerberoastable; key-credential writes should be removed after use.",
    tools: [
      link("PowerView", PV),
      link("BloodyAD", BLOODYAD),
      link("targetedKerberoast", TARGETED_KERBEROAST),
      link("Whisker", WHISKER),
      link("PyWhisker", PYWHISKER),
    ],
    refs: [link("BloodHound reference", docs("generic-write"))],
  },
  WriteDacl: {
    abuse:
      "Rewrite the target's DACL and grant yourself rights such as GenericAll, DCSync or WriteOwner.",
    opsec:
      "DACL edits produce 5136/4662 on the target. Restore the original security descriptor after the operation if the engagement requires cleanup.",
    tools: [
      link("impacket dacledit.py", impacket("dacledit.py")),
      link("PowerView", PV),
      link("BloodyAD", BLOODYAD),
    ],
    refs: [link("BloodHound reference", docs("write-dacl"))],
  },
  WriteOwner: {
    abuse:
      "Take ownership of the object, then change its DACL to grant yourself full control.",
    opsec:
      "Ownership changes write 5136 events on the object; an unexpected owner is easy for defenders to spot.",
    tools: [
      link("impacket owneredit.py", impacket("owneredit.py")),
      link("PowerView", PV),
      link("BloodyAD", BLOODYAD),
    ],
    refs: [link("BloodHound reference", docs("write-owner"))],
  },
  Owns: {
    abuse:
      "As owner you can rewrite the object's DACL and grant yourself full control even without explicit rights.",
    opsec:
      "Changing a DACL as owner still leaves 5136/4662 events; the ownership itself may already be a deliberate delegation.",
    tools: [
      link("impacket dacledit.py", impacket("dacledit.py")),
      link("PowerView", PV),
      link("BloodyAD", BLOODYAD),
    ],
    refs: [link("BloodHound reference", docs("owns"))],
  },
  AllExtendedRights: {
    abuse:
      "Holds every extended right on the object, including password reset on users and replication rights on domains.",
    opsec:
      "The right itself is not suspicious; what you do with it is. Password resets and DCSync both produce clear directory or replication events.",
    tools: [
      link("PowerView", PV),
      link("BloodyAD", BLOODYAD),
      link("impacket secretsdump.py", impacket("secretsdump.py")),
    ],
    refs: [link("BloodHound reference", docs("all-extended-rights"))],
  },
  ForceChangePassword: {
    abuse:
      "Reset the target account's password without knowing the current one, then authenticate as that account.",
    opsec:
      "Password resets log 4723/4724 and break the real user's logon. Consider a password you can revert if the engagement allows it.",
    tools: [
      link("PowerView", PV),
      link("BloodyAD", BLOODYAD),
      link("rpcclient", RPCCLIENT),
    ],
    refs: [link("BloodHound reference", docs("force-change-password"))],
  },
  AddMember: {
    abuse:
      "Add any principal to the target group; the new member inherits every right granted to the group.",
    opsec:
      "Group changes log 4728/4732/4756. Added members stand out in directory change reviews.",
    tools: [link("PowerView", PV), link("BloodyAD", BLOODYAD)],
    refs: [link("BloodHound reference", docs("add-member"))],
  },
  AddSelf: {
    abuse: "Add your own principal to the target group and inherit its rights.",
    opsec: "Membership changes log 4728/4732/4756 and are easy to review.",
    tools: [link("PowerView", PV), link("BloodyAD", BLOODYAD)],
    refs: [link("BloodHound reference", docs("add-self"))],
  },
  AddKeyCredentialLink: {
    abuse:
      "Write msDS-KeyCredentialLink to create shadow credentials and authenticate as the target with a certificate over PKINIT.",
    opsec:
      "Key-credential writes leave 5136/4662 events. Remove the added credential after obtaining the ticket or hash.",
    tools: [
      link("Whisker", WHISKER),
      link("PyWhisker", PYWHISKER),
      link("Certipy shadow", CERTIPY),
      link("BloodyAD", BLOODYAD),
    ],
    refs: [link("BloodHound reference", docs("add-key-credential-link"))],
  },
  WriteSPN: {
    abuse:
      "Write servicePrincipalName on the account, request a service ticket for it and crack the ticket offline.",
    opsec:
      "SPN writes are 5136 events, and 4769 ticket requests for an unusual SPN are visible to defenders.",
    tools: [
      link("targetedKerberoast", TARGETED_KERBEROAST),
      link("PowerView", PV),
      link("BloodyAD", BLOODYAD),
    ],
    refs: [link("BloodHound reference", docs("write-spn"))],
  },
  WriteAccountRestrictions: {
    abuse:
      "Modify logon-information and account-restriction attributes on the object, which can weaken authentication restrictions or enable delegation.",
    opsec:
      "Attribute writes are 5136 events on the account; record original values before changing them.",
    tools: [link("PowerView", PV), link("BloodyAD", BLOODYAD)],
    refs: [link("BloodHound reference", docs("write-account-restrictions"))],
  },
  WriteAltSecurityIdentities: {
    abuse:
      "Write altSecurityIdentities so a certificate you hold maps to the target account for PKINIT authentication.",
    opsec:
      "The write is a 5136 event; any certificate mapped to a privileged account should be removed after use.",
    tools: [link("PowerView", PV), link("BloodyAD", BLOODYAD), link("Certipy", CERTIPY)],
    refs: [link("BloodHound reference", docs("write-alt-security-identities"))],
  },
  WritePublicInformation: {
    abuse:
      "Write public information attributes such as description or info; useful for influence or storing data, not for direct privilege escalation.",
    opsec: "Readable by any authenticated user, including defenders.",
    tools: [link("PowerView", PV), link("BloodyAD", BLOODYAD)],
    refs: [link("BloodHound reference", docs("write-public-information"))],
  },
  DCSync: {
    abuse:
      "Replicate directory secrets as a domain controller and recover account hashes and Kerberos keys.",
    opsec:
      "DCSync produces 4662 events with the replication GUIDs (1131f6aa/1131f6ad) and is noisy on mature domain controllers.",
    tools: [
      link("impacket secretsdump.py", impacket("secretsdump.py")),
      link("Mimikatz", MIMIKATZ),
    ],
    refs: [link("BloodHound reference", docs("dc-sync"))],
  },
  GetChanges: {
    abuse:
      "Request directory replication changes. Together with GetChangesAll it is enough to perform DCSync.",
    opsec: "Replication requests produce 4662 events and may trigger replication-rights alerts.",
    tools: [
      link("impacket secretsdump.py", impacket("secretsdump.py")),
      link("Mimikatz", MIMIKATZ),
    ],
    refs: [link("BloodHound reference", docs("get-changes"))],
  },
  GetChangesAll: {
    abuse:
      "Replicate every directory change. Together with GetChanges it enables DCSync against the domain.",
    opsec: "Replication requests produce 4662 events and may trigger replication-rights alerts.",
    tools: [
      link("impacket secretsdump.py", impacket("secretsdump.py")),
      link("Mimikatz", MIMIKATZ),
    ],
    refs: [link("BloodHound reference", docs("get-changes-all"))],
  },
  GetChangesInFilteredSet: {
    abuse:
      "Replicate directory changes in a filtered set; on its own it is narrower than full DCSync but can expose secrets when combined with other rights.",
    opsec: "Replication operations are logged in 4662 events.",
    tools: [
      link("impacket secretsdump.py", impacket("secretsdump.py")),
      link("Mimikatz", MIMIKATZ),
    ],
    refs: [link("BloodHound reference", docs("get-changes-in-filtered-set"))],
  },
  ReadGMSAPassword: {
    abuse:
      "Read the gMSA password blob and recover the managed service account's password.",
    opsec:
      "LDAP reads of msDS-ManagedPassword are 4662 events; using the recovered password may show unusual service-account logons.",
    tools: [link("gMSADumper", GMSADUMPER), link("BloodyAD", BLOODYAD), link("NetExec", NETEXEC)],
    refs: [link("BloodHound reference", docs("read-gmsa-password"))],
  },
  ReadLAPSPassword: {
    abuse:
      "Read the local administrator password from the computer's LAPS attributes and authenticate locally.",
    opsec:
      "LDAP reads of ms-Mcs-AdmPwd / msLAPS-Password are 4662 events; a local admin logon is 4624 type 10.",
    tools: [link("LAPSToolkit", LAPSTOOLKIT), link("SharpLAPS", SHARPLAPS)],
    refs: [link("BloodHound reference", docs("read-laps-password"))],
  },
  AdminTo: {
    abuse:
      "Local administrator on the target computer; use it for remote code execution or credential dumping.",
    opsec:
      "Impacket and PsExec-style execution creates a service and logs 7045/4624 type 3; WMI execution leaves 4688 and WMI-Activity traces.",
    tools: [
      link("impacket psexec.py", impacket("psexec.py")),
      link("impacket wmiexec.py", impacket("wmiexec.py")),
      link("NetExec", NETEXEC),
    ],
    refs: [link("BloodHound reference", docs("admin-to"))],
  },
  CanRDP: {
    abuse: "Allowed to log on to the target computer through Remote Desktop.",
    opsec: "RDP logons produce 4624 type 10 and a visible interactive session.",
    tools: [link("FreeRDP", FREERDP)],
    refs: [link("BloodHound reference", docs("can-rdp"))],
  },
  CanPSRemote: {
    abuse: "Allowed to run PowerShell remoting commands on the target computer.",
    opsec: "WinRM logons produce 4624 type 3 and PowerShell operational logs on the target.",
    tools: [
      link("Evil-WinRM", EVILWINRM),
      link("NetExec", NETEXEC),
      link("PowerView", PV),
    ],
    refs: [link("BloodHound reference", docs("can-ps-remote"))],
  },
  ExecuteDCOM: {
    abuse: "Execute code on the target computer through DCOM.",
    opsec: "DCOM execution leaves DCOM and process-creation events on the target.",
    tools: [link("impacket dcomexec.py", impacket("dcomexec.py"))],
    refs: [link("BloodHound reference", docs("execute-dcom"))],
  },
  SQLAdmin: {
    abuse:
      "Administrative rights on the target SQL Server; execute OS commands through xp_cmdshell or extract database data.",
    opsec: "SQL logons and xp_cmdshell usage are logged on the SQL host and in the SQL error log.",
    tools: [link("PowerUpSQL", POWERUPSQL), link("impacket mssqlclient.py", impacket("mssqlclient.py"))],
    refs: [link("BloodHound reference", docs("sql-admin"))],
  },
  HasSession: {
    abuse:
      "A user has an active logon session on the target computer; credentials or tokens may be recoverable there.",
    opsec:
      "Dumping LSASS opens a handle to lsass.exe and produces 4656/4663 or EDR alerts; remote execution on the computer is also logged.",
    tools: [
      link("Mimikatz", MIMIKATZ),
      link("impacket secretsdump.py", impacket("secretsdump.py")),
      link("NetExec", NETEXEC),
    ],
    refs: [link("BloodHound reference", docs("has-session"))],
  },
  Enroll: {
    abuse:
      "Can enroll on the certificate template. The real impact depends on template flags (subject name, EKU, enrollment agent, manager approval), i.e. the ESC1-ESC16 patterns.",
    opsec:
      "Enrollment writes 4886/4887 events on the CA; a certificate request with an unusual SAN is easy to spot.",
    tools: [link("Certipy", CERTIPY), link("Certify", CERTIFY)],
    refs: [link("BloodHound reference", docs("enroll"))],
  },
  ManageCA: {
    abuse:
      "Manage the Enterprise CA. This can be used to grant yourself officer or issue rights and abuse ESC7.",
    opsec: "CA configuration and rights changes are logged on the CA host and in the CA audit log.",
    tools: [link("Certipy", CERTIPY)],
    refs: [link("BloodHound reference", docs("manage-ca"))],
  },
  ManageCertificates: {
    abuse:
      "Manage certificate requests on the Enterprise CA; approve or issue pending requests, a key part of ESC7.",
    opsec: "Certificate issuance and request approval are logged in the CA audit log.",
    tools: [link("Certipy", CERTIPY), link("Certify", CERTIFY)],
    refs: [link("BloodHound reference", docs("manage-certificates"))],
  },
  WritePKIEnrollmentFlag: {
    abuse:
      "Edit the CA's enrollment flags, for example to allow SAN attributes in requests (the ESC6-style EDITF_ATTRIBUTESUBJECTALTNAME2 setting).",
    opsec: "CA configuration changes are logged on the CA and replicated through the directory.",
    tools: [link("Certipy", CERTIPY), link("BloodyAD", BLOODYAD)],
    refs: [link("BloodHound reference", docs("write-pki-enrollment-flag"))],
  },
  WritePKINameFlag: {
    abuse: "Edit the CA's name flags, which control how subject names are handled in requests.",
    opsec: "CA configuration changes are logged on the CA and replicated through the directory.",
    tools: [link("Certipy", CERTIPY), link("BloodyAD", BLOODYAD)],
    refs: [link("BloodHound reference", docs("write-pki-name-flag"))],
  },
  AddAllowedToAct: {
    abuse:
      "Write msDS-AllowedToActOnBehalfOfOtherIdentity on the target to configure resource-based constrained delegation.",
    opsec: "The attribute write is a 5136 event on the target computer object.",
    tools: [
      link("impacket rbcd.py", impacket("rbcd.py")),
      link("Rubeus", RUBEUS),
      link("PowerView", PV),
    ],
    refs: [link("BloodHound reference", docs("add-allowed-to-act"))],
  },
  AllowedToAct: {
    abuse:
      "An existing resource-based constrained delegation entry lets the principal obtain a service ticket acting as any user to the target.",
    opsec: "S4U2Self/S4U2Proxy ticket requests produce 4769 events with unusual service names.",
    tools: [link("impacket getST.py", impacket("getST.py")), link("Rubeus", RUBEUS)],
    refs: [link("BloodHound reference", docs("allowed-to-act"))],
  },
  AllowedToDelegate: {
    abuse:
      "Constrained delegation lets the principal obtain service tickets as any user to the listed services on the target.",
    opsec: "S4U2Proxy ticket requests produce 4769 events and are visible to defenders.",
    tools: [link("impacket getST.py", impacket("getST.py")), link("Rubeus", RUBEUS)],
    refs: [link("BloodHound reference", docs("allowed-to-delegate"))],
  },
  CoerceToTGT: {
    abuse:
      "Unconstrained delegation on the target; coerce a privileged host to authenticate and capture its forwarded TGT.",
    opsec: "Coercion traffic and unusual authentication requests are visible in network and authentication logs.",
    tools: [link("Rubeus", RUBEUS), link("PetitPotam", PETITPOTAM)],
    refs: [link("BloodHound reference", docs("coerce-to-tgt"))],
  },
  AbuseTGTDelegation: {
    abuse:
      "The trust allows TGT delegation; combine it with unconstrained delegation to capture a forwarded ticket across the trust.",
    opsec: "Coercion and cross-trust authentication produce unusual ticket requests.",
    tools: [link("Rubeus", RUBEUS), link("PetitPotam", PETITPOTAM)],
    refs: [link("BloodHound reference", docs("abuse-tgt-delegation"))],
  },
  SameForestTrust: {
    abuse:
      "Trust between domains inside the same forest. Same-forest domains share the forest trust boundary, so a compromise in one domain weakens the others.",
    opsec: "Cross-domain ticket requests produce 4769 events on the target domain.",
    tools: [link("impacket getST.py", impacket("getST.py")), link("impacket raiseChild.py", impacket("raiseChild.py"))],
    refs: [link("BloodHound reference", docs("same-forest-trust"))],
  },
  CrossForestTrust: {
    abuse:
      "Trust between domains in different forests. A compromised trust account or SID-history abuse can cross the forest boundary.",
    opsec: "Cross-forest authentication creates 4769 events and trust-account logons on the remote forest.",
    tools: [link("impacket raiseChild.py", impacket("raiseChild.py")), link("impacket getST.py", impacket("getST.py"))],
    refs: [link("BloodHound reference", docs("cross-forest-trust"))],
  },
  GPLink: {
    abuse:
      "A GPO is linked to the target. If you can edit that GPO or link another one, its settings apply to every object under the target.",
    opsec: "SYSVOL edits and new scheduled tasks produce 5136/4688 traces at the next policy refresh.",
    tools: [link("SharpGPOAbuse", SHARPGPOABUSE), link("pyGPOAbuse", PYGPOABUSE), link("Set-GPLink", GPLINK_CMD)],
    refs: [link("BloodHound reference", docs("gp-link"))],
  },
  WriteGPLink: {
    abuse:
      "Can link GPOs to the target OU or domain. Link a GPO you control to push scheduled tasks, scripts or settings to its objects.",
    opsec: "Linking writes 5136 events on the container and the GPO applies at the next policy refresh.",
    tools: [link("Set-GPLink", GPLINK_CMD), link("SharpGPOAbuse", SHARPGPOABUSE), link("pyGPOAbuse", PYGPOABUSE)],
    refs: [link("BloodHound reference", docs("write-gp-link"))],
  },
  MemberOf: {
    abuse: "Group membership — the principal inherits every right and logon right granted to the target group.",
    tools: [],
    refs: [link("BloodHound reference", docs("member-of"))],
  },
  Contains: {
    abuse: "Container or OU holds the target object; structural relationship with no direct privilege by itself.",
    tools: [],
    refs: [link("BloodHound reference", docs("contains"))],
  },
  LocalToComputer: {
    abuse: "A local group on the target computer; structural relationship used to anchor local group membership.",
    tools: [link("PowerView", PV), link("NetExec", NETEXEC)],
    refs: [link("BloodHound reference", docs("local-to-computer"))],
  },
  MemberOfLocalGroup: {
    abuse:
      "Member of a local group on the target computer. The impact depends on the group (Administrators, Remote Desktop Users, Backup Operators, etc.).",
    tools: [link("PowerView", PV), link("NetExec", NETEXEC)],
    refs: [link("BloodHound reference", docs("member-of-local-group"))],
  },
  ClaimSpecialIdentity: {
    abuse:
      "The principal can claim a special identity's privileges through group nesting (for example via a primary group or well-known SID).",
    tools: [link("PowerView", PV)],
    refs: [link("BloodHound reference", docs("claim-special-identity"))],
  },
  RemoteInteractiveLogonRight: {
    abuse: "Holds the Remote Interactive Logon right on the target computer (RDP access).",
    opsec: "RDP logons produce 4624 type 10 and a visible interactive session.",
    tools: [link("FreeRDP", FREERDP)],
    refs: [link("BloodHound reference", docs("remote-interactive-logon-right"))],
  },
  HasSIDHistory: {
    abuse:
      "The account carries extra SIDs from another domain or forest; those SIDs can grant access across the boundary.",
    opsec: "SID-history tickets produce 4769 events with ExtraSids on the target domain.",
    tools: [link("Mimikatz", MIMIKATZ)],
    refs: [link("BloodHound reference", docs("has-sid-history"))],
  },
  DCFor: {
    abuse: "Domain controller for the target domain; structural relationship.",
    tools: [],
    refs: [link("BloodHound reference", docs("dc-for"))],
  },
  SpoofSIDHistory: {
    abuse: "Can add a spoofed SID history entry to the target object, which can cross a domain trust boundary.",
    tools: [link("Mimikatz", MIMIKATZ)],
    refs: [link("BloodHound reference", docs("spoof-sid-history"))],
  },
  DumpSMSAPassword: {
    abuse: "Can read the managed service account password for the target MSA.",
    tools: [],
    refs: [link("BloodHound reference", docs("dump-smsa-password"))],
  },
  SyncLAPSPassword: {
    abuse: "Can read the LAPS password through directory replication rights.",
    tools: [link("LAPSToolkit", LAPSTOOLKIT)],
    refs: [link("BloodHound reference", docs("sync-laps-password"))],
  },
  RootCAFor: {
    abuse: "Root CA for the target domain or CA; structural ADCS relationship.",
    tools: [link("Certipy", CERTIPY)],
    refs: [link("BloodHound reference", docs("root-ca-for"))],
  },
  NTAuthStoreFor: {
    abuse: "NTAuth store for the target domain; structural ADCS relationship.",
    tools: [link("Certipy", CERTIPY)],
    refs: [link("BloodHound reference", docs("nt-auth-store-for"))],
  },
  HostsCAService: {
    abuse: "Computer hosts the Enterprise CA service; structural ADCS relationship.",
    tools: [link("Certipy", CERTIPY)],
    refs: [link("BloodHound reference", docs("hosts-ca-service"))],
  },
  PublishedTo: {
    abuse: "The certificate template is published to the target Enterprise CA; structural ADCS relationship.",
    tools: [link("Certipy", CERTIPY), link("Certify", CERTIFY)],
    refs: [link("BloodHound reference", docs("published-to"))],
  },
  DelegatedEnrollmentAgent: {
    abuse: "Can act as an enrollment agent for the target template; structural ADCS relationship.",
    tools: [link("Certipy", CERTIPY)],
    refs: [link("BloodHound reference", docs("delegated-enrollment-agent"))],
  },
};

const SE_TOOLS: EdgeHelpLink[] = [
  link("GodPotato", GODPOTATO),
  link("PrintSpoofer", PRINTSPOOFER),
];

const fallback = (rel: string): EdgeHelp => {
  if (rel === "SeRemoteInteractiveLogonRight") {
    return {
      abuse: "Holds the Remote Interactive Logon right on the target computer (RDP access).",
      opsec: "RDP logons produce 4624 type 10 and a visible interactive session.",
      tools: [link("FreeRDP", FREERDP)],
      refs: [link("BloodHound reference", docs("remote-interactive-logon-right"))],
    };
  }
  if (rel.startsWith("Se")) {
    const impersonation = rel === "SeImpersonatePrivilege" || rel === "SeAssignPrimaryTokenPrivilege";
    return {
      abuse: `Windows privilege ${rel} on the target computer. Impact depends on the privilege: impersonation tokens, backup/restore, debug or take-ownership rights each lead to different escalation paths.`,
      opsec: "Token impersonation and privileged file access are high-signal EDR events on the host.",
      tools: impersonation ? [...SE_TOOLS] : [],
      refs: [link("BloodHound edge types", docs("overview"))],
    };
  }
  return {
    abuse: `No curated tool mapping for ${rel} yet. The BloodHound edge reference covers abuse and detection notes.`,
    tools: [],
    refs: [link("BloodHound edge types", docs("overview"))],
  };
};

export function edgeToolHelp(rel: string): EdgeHelp {
  return HELP[rel] ?? fallback(rel);
}
