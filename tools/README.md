# Toolbox

Each subdirectory is one tool. The core scans this directory (`TOOLS_DIR`,
mounted read-only at `/opt/tools` by `docker-compose.yml`) and the panel lists
whatever it finds. Payloads are built clean — no tool is ever embedded in an
artifact. Instead the operator picks a tool and a target path in the tools tab
of the console workspace pane (or calls `POST /api/sessions/:sid/push-tool` /
the MCP `push_tool` tool) and the core streams the tool's artifact over the
session's live beacon
as `512 KB` `push` chunks. The agent writes each chunk at its offset, truncates
the file at the declared total and verifies the whole-file SHA-256 on disk.

A tool directory holds a `manifest.json` and the single artifact file that
gets pushed:

```json
{
  "name": "Display name",
  "description": "What it does",
  "entry": "tool.exe",
  "artifact": "tool.exe",
  "run": "powershell -NoP -ExecutionPolicy Bypass -File \"{dir}\\tool.ps1\"",
  "requires": ["tool.exe"],
  "source": "https://github.com/owner/repo",
  "ref": "v1.2.3",
  "upstream": "https://github.com/original/project",
  "license": "MIT"
}
```

- `artifact` is the file pushed to the target. `entry` is kept as a display
  alias; when `artifact` is omitted the scanner falls back to `entry`, and to
  the only file in the directory.
- `requires` names files that must exist for the tool to be usable. A missing
  file leaves the entry in the catalog marked unavailable with the reason.
- `run` is shown in the panel with `{dir}` replaced by the directory of the
  pushed path. `{domain}` and `{hostname}` are left for the operator to fill.
- `source` / `ref` are where the artifact came from and the pinned tag or
  commit (full commit SHA for in-flight repos). `upstream` names the original
  project when the binary is a prebuilt build taken from `Flangvik/SharpCollection`.
- `unavailable` (a string) marks an entry that cannot be pushed at all; the
  string is the reason shown in the panel.

Tool ids are lowercase letters, digits, `-` or `_`, 32 characters max. One
artifact is limited to 64 MB and 240-character absolute Windows paths
(`X:\...` or `\\server\share\...`); when no path is given the push lands in
`C:\ProgramData\rc\tools\<artifact>`.

## Fetching the catalog

All pinned GitHub artifacts can be re-fetched with `tools/fetch.py` (Python
3.8+, standard library only):

```
python tools/fetch.py                 # download, verify SHA-256, write manifests
python tools/fetch.py --only mimikatz,rubeus
python tools/fetch.py --cache <dir>   # reuse <dir>/<id>/<downloaded file> inputs
```

Every source file is verified against the SHA-256 pinned in `fetch.py` before
anything is written; a mismatch aborts that entry. The fetched artifacts total
about 104 MB. For `SharpCollection` the script pulls the 101 files of
`NetFramework_4.7_Any` at the pinned commit through the GitHub API and repacks
them deterministically into `SharpCollection-NetFramework_4.7_Any.zip`.
Fetched artifacts are not committed to this repository; run the fetch command
above before starting the stack (or after, then refresh the toolbox). The three
built-in helpers under `getuserspns/`, `adinfo/` and `adcs/` ship in-tree.

## Catalog (40 external entries)

| # | id | tool | artifact | size | source @ ref |
|---|----|------|----------|------|--------------|
| 1 | `mimikatz` | Mimikatz | `mimikatz.exe` | 1.29 MB | gentilkiwi/mimikatz `2.2.0-20220919` |
| 2 | `rubeus` | Rubeus | `Rubeus.exe` | 0.45 MB | Flangvik/SharpCollection `9f50041f5fa8` (GhostPack/Rubeus) |
| 3 | `sharphound` | SharpHound | `SharpHound.exe` | 1.31 MB | SpecterOps/SharpHound `v2.18.0` |
| 4 | `sharpview` | SharpView | `SharpView.exe` | 0.70 MB | tevora-threat/SharpView `b60456286b41` |
| 5 | `powerview` | PowerView | `PowerView.ps1` | 0.73 MB | PowerShellMafia/PowerSploit `d943001a7def` |
| 6 | `seatbelt` | Seatbelt | `Seatbelt.exe` | 0.58 MB | Flangvik/SharpCollection `9f50041f5fa8` (GhostPack/Seatbelt) |
| 7 | `sharpup` | SharpUp | `SharpUp.exe` | 0.04 MB | Flangvik/SharpCollection `9f50041f5fa8` (GhostPack/SharpUp) |
| 8 | `winpeas` | WinPEAS | `winPEASx64.exe` | 11.51 MB | peass-ng/PEASS-ng `20261216-710a5638` |
| 9 | `privesccheck` | PrivescCheck | `PrivescCheck.ps1` | 0.53 MB | itm4n/PrivescCheck `2026.12.16-1` |
| 10 | `sharpdpapi` | SharpDPAPI | `SharpDPAPI.exe` | 0.15 MB | Flangvik/SharpCollection `9f50041f5fa8` (GhostPack/SharpDPAPI) |
| 11 | `sharpchromium` | SharpChromium | `SharpChromium.exe` | 0.48 MB | Flangvik/SharpCollection `9f50041f5fa8` (GhostPack/SharpChromium) |
| 12 | `lazagne` | LaZagne | `LaZagne.exe` | 9.67 MB | AlessandroZ/LaZagne `v2.4.7` |
| 13 | `snaffler` | Snaffler | `Snaffler.exe` | 0.47 MB | SnaffCon/Snaffler `1.0.244` |
| 14 | `donpapi` | DonPAPI | `DonPAPI-1.2.0.zip` | 2.52 MB | login-securite/DonPAPI `V1.2.0` |
| 15 | `sharpgpoabuse` | SharpGPOAbuse | `SharpGPOAbuse.exe` | 0.07 MB | Flangvik/SharpCollection `9f50041f5fa8` (FSecureLABS/SharpGPOAbuse) |
| 16 | `certify` | Certify | `Certify.exe` | 0.95 MB | Flangvik/SharpCollection `9f50041f5fa8` (GhostPack/Certify) |
| 17 | `certipy` | Certipy | `Certipy.exe` | 25.52 MB | ly4k/Certipy `5.1.0` |
| 18 | `locksmith` | Locksmith | `Invoke-Locksmith.ps1` | 0.24 MB | jakehildreth/Locksmith `2026.12.61142` |
| 19 | `pspkiaudit` | PSPKIAudit | `PSPKIAudit.zip` | 0.02 MB | GhostPack/PSPKIAudit `ab1c606daf46` |
| 20 | `grouper2` | Grouper2 | `Grouper2.exe` | 0.61 MB | Flangvik/SharpCollection `9f50041f5fa8` (l0ss/Grouper2) |
| 21 | `group3r` | Group3r | `Group3r.exe` | 0.56 MB | Group3r/Group3r `1.0.69` |
| 22 | `adrecon` | ADRecon | `ADRecon.ps1` | 0.57 MB | ADRecon/ADRecon `d2ba12c71aef` |
| 23 | `lapstoolkit` | LAPSToolkit | `LAPSToolkit.ps1` | 0.09 MB | leoloobeek/LAPSToolkit `4560af750b74` |
| 24 | `sharpwmi` | SharpWMI | `SharpWMI.exe` | 0.05 MB | Flangvik/SharpCollection `9f50041f5fa8` (GhostPack/SharpWMI) |
| 25 | `winpwn` | WinPwn | `WinPwn.ps1` | 0.24 MB | S3cur3Th1sSh1t/WinPwn `cba1769c2d42` |
| 26 | `invoke-sessionhunter` | Invoke-SessionHunter | `Invoke-SessionHunter.ps1` | 0.03 MB | Leo4j/Invoke-SessionHunter `5c89c84cd4b2` |
| 27 | `mailsniper` | MailSniper | `MailSniper.ps1` | 0.68 MB | dafthack/MailSniper `855dc760eb42` |
| 28 | `powerupsql` | PowerUpSQL | `PowerUpSQL.ps1` | 1.20 MB | NetSPI/PowerUpSQL `7d73373b0751` |
| 29 | `inveigh` | Inveigh | `Inveigh.exe` | 0.12 MB | Flangvik/SharpCollection `9f50041f5fa8` (Kevin-Robertson/Inveigh) |
| 30 | `sharphoundcommon` | SharpHoundCommon | `SharpHoundCommon.zip` | 0.46 MB | SpecterOps/SharpHoundCommon `96f54e8d39f1` |
| 31 | `sharpcollection` | SharpCollection | `SharpCollection-NetFramework_4.7_Any.zip` | 28.83 MB | Flangvik/SharpCollection `9f50041f5fa8` |
| 32 | `purplesharp` | PurpleSharp | `PurpleSharp_x64.exe` | 1.07 MB | mvelazc0/PurpleSharp `v1.3` |
| 33 | `krbrelayup` | KrbRelayUp | `KrbRelayUp.exe` | 1.06 MB | Flangvik/SharpCollection `9f50041f5fa8` (Dec0ne/KrbRelayUp) |
| 34 | `coercer` | Coercer | `Coercer-2.4.3.zip` | 7.82 MB | p0dalirius/Coercer `2.4.3` |
| 35 | `petitpotam` | PetitPotam | `PetitPotam.exe` | 0.10 MB | topotam/PetitPotam `c5d5221dc5e6` |
| 36 | `dfscoerce` | DFSCoerce | `dfscoerce.py` | 0.01 MB | Wh04m1001/DFSCoerce `e6f50871f17a` |
| 37 | `roadtools` | ROADtools | `ROADtools.zip` | 1.24 MB | dirkjanm/ROADtools `e8477288dfb3` |
| 38 | `aadinternals` | AADInternals | `AADInternals.zip` | 2.01 MB | Gerenios/AADInternals `13f207d9ec08` |
| 39 | `bloodhound-ingestor` | BloodHound Ingestor | `BloodHound.py-1.0.1.zip` | 0.06 MB | dirkjanm/BloodHound.py `v1.0.1` |
| 40 | `forestdruid` | Forest Druid | — | unavailable | commercial Semperis product, no public GitHub repo (semperis.com/forest-druid) |

The 12 SharpCollection-sourced entries are the prebuilt `.NET 4.7 AnyCPU`
binaries Flangvik/SharpCollection publishes from the upstream project's source;
their `upstream` field points at the original repo. `sharpcollection` itself is
the whole 101-binary folder zipped at the same pinned commit.

`donpapi`, `pspkiaudit`, `coercer`, `roadtools`, `aadinternals`,
`bloodhound-ingestor` and `sharphoundcommon` are source trees shipped as their
pinned GitHub zipball; the `run` hint in the manifest shows the
`Expand-Archive` + `pip install` / `Import-Module` start. `mimikatz` pushes the
x64 `mimikatz.exe` extracted from `mimikatz_trunk.zip`; `sharphound` pushes the
`SharpHound.exe` from the v2.18.0 release zip.

## Built-in helpers

Three in-house PowerShell helpers stay in the catalog and are pushed
the same way:

| id | artifact | what |
|----|----------|------|
| `getuserspns` | `getuserspns.ps1` | LDAP SPN scan for kerberoastable accounts, no RSAT |
| `adinfo` | `adinfo.ps1` | password policy, machine quota, trusts, privileged groups |
| `adcs` | `adcs.ps1` | CA/template enumeration with ESC1-ESC4 heuristics |

## Adding a tool

1. Create `tools/<id>/manifest.json` with the fields above (or add an entry
   to `fetch.py` with a pinned `sha256` and run it).
2. Drop the one artifact file next to it.
3. Call `GET /api/tools` (or refresh the panel) — the entry appears with its
   SHA-256 and size, ready to push to any live session.
