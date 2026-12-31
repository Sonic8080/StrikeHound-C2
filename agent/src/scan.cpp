#include "scan.hpp"

// winsock2 before windows.h: mingw's headers only declare the socket types
// when _WINSOCKAPI_ is already defined.
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <iphlpapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cwctype>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "winutil.hpp"

namespace rc {
namespace {

using nlohmann::json;
namespace fs = std::filesystem;

// A CVE rule only fires when its precondition holds and the host build is
// below the fixed build for the host's servicing branch.
enum class Pre {
  None,
  Smb1,
  RdpLegacy,
  Dc,
  Spooler,
  Msdt,
  Outlook,
  Iis,
  HyperV,
  HyperVVsp,
  Ike,
  Wsus,
  Sshd,
  DnsServer,
  Wds,
  IscsiTarget,
  Adcs,
  Rras,
  Sstp,
  DhcpServer,
  Rasman,
  AgereModem,
  Ldap,
  DotNet,
  Kpssvc,
  Exchange
};

// Branch 26100 is shared by Windows 11 24H2 and Windows Server 2025; their
// fix levels diverge, so each row carries both. 0 means the scope is not
// affected by the CVE and the row never fires for it.
struct CveFix {
  int build;
  int client_ubr;
  int server_ubr;
};

struct CveRule {
  const char* id;
  const char* name;
  const char* sev;
  const char* kind;
  const char* detail;
  const char* action;
  const CveFix* fixes;
  size_t fix_count;
  Pre pre;
  bool verify;
  const char* poc;
};

#include "scan_data.inc"

constexpr DWORD kServiceQueryBuffer = 8 * 1024;

int64_t now_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string lower_ascii(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool contains_ci(const std::string& hay, const std::string& needle) {
  if (needle.empty()) return true;
  const std::string h = lower_ascii(hay);
  const std::string n = lower_ascii(needle);
  return h.find(n) != std::string::npos;
}

// Windows name APIs report the length with or without the terminating NUL
// depending on the call; trimming here keeps every caller honest.
std::string wtrim(const wchar_t* p, DWORD n) {
  while (n > 0 && p[n - 1] == L'\0') --n;
  return wide_to_utf8(std::wstring(p, n));
}

std::wstring lower_w(std::wstring s) {
  for (wchar_t& c : s) c = static_cast<wchar_t>(std::towlower(c));
  return s;
}

// ---------------------------------------------------------------- registry

bool reg_key(HKEY root, const wchar_t* sub) {
  HKEY k = nullptr;
  if (RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) return false;
  RegCloseKey(k);
  return true;
}

bool reg_has(HKEY root, const wchar_t* sub, const wchar_t* name) {
  DWORD size = 0;
  return RegGetValueW(root, sub, name, RRF_RT_ANY, nullptr, nullptr, &size) == ERROR_SUCCESS;
}

DWORD reg_dword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD fallback) {
  DWORD value = 0;
  DWORD size = sizeof(value);
  if (RegGetValueW(root, sub, name, RRF_RT_REG_DWORD, nullptr, &value, &size) != ERROR_SUCCESS) {
    return fallback;
  }
  return value;
}

std::wstring reg_sz(HKEY root, const wchar_t* sub, const wchar_t* name) {
  wchar_t buf[1024];
  DWORD size = sizeof(buf);
  if (RegGetValueW(root, sub, name, RRF_RT_REG_SZ, nullptr, buf, &size) != ERROR_SUCCESS) {
    return L"";
  }
  const size_t chars = size / sizeof(wchar_t);
  return std::wstring(buf, chars > 0 ? chars - 1 : 0);
}

DWORD reg_value_count(HKEY root, const wchar_t* sub) {
  HKEY k = nullptr;
  if (RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
  DWORD values = 0;
  if (RegQueryInfoKeyW(k, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &values, nullptr,
                       nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
    values = 0;
  }
  RegCloseKey(k);
  return values;
}

std::vector<std::wstring> reg_subkeys(HKEY root, const wchar_t* sub) {
  std::vector<std::wstring> out;
  HKEY k = nullptr;
  if (RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) return out;
  for (DWORD i = 0;; ++i) {
    wchar_t name[512];
    DWORD len = 512;
    if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
    out.emplace_back(name, len);
  }
  RegCloseKey(k);
  return out;
}

// ---------------------------------------------------------------- filesystem

bool file_exists(const std::wstring& path) {
  return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Driver packages stay in the DriverStore even when the device is not plugged
// in, so an inbox driver that lacks an active System32\drivers copy is still
// found by its package folder name (ltmdm64.inf_amd64_...).
bool dir_has_prefix(const std::wstring& dir, const std::wstring& prefix) {
  std::error_code ec;
  fs::directory_iterator it(dir, ec);
  const fs::directory_iterator end;
  while (!ec && it != end) {
    if (lower_w(it->path().filename().wstring()).rfind(prefix, 0) == 0) return true;
    it.increment(ec);
  }
  return false;
}

std::string read_head(const std::wstring& path, size_t max_bytes) {
  HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (f == INVALID_HANDLE_VALUE) return "";
  std::string out(max_bytes, '\0');
  DWORD got = 0;
  if (!ReadFile(f, out.data(), static_cast<DWORD>(max_bytes), &got, nullptr)) got = 0;
  CloseHandle(f);
  out.resize(got);
  return out;
}

// ---------------------------------------------------------------- ACL probes
//
// Every writability question is "can a standard user write here", not "can this
// process write here". An elevated agent can write everywhere, so a token-based
// test would flag the whole machine. Reading the DACL answers the attacker's
// question directly and leaves no probe file on disk.

std::string sid_label(PSID sid) {
  wchar_t name[256];
  DWORD name_len = 256;
  wchar_t domain[256];
  DWORD domain_len = 256;
  SID_NAME_USE use;
  if (LookupAccountSidW(nullptr, sid, name, &name_len, domain, &domain_len, &use)) {
    return wide_to_utf8(std::wstring(name, name_len));
  }
  return "well-known SID";
}

// True when a broad principal is granted one of the wanted access bits.
// Canonical DACLs put deny ACEs first, so a matching deny wins.
bool acl_broad_grant(ACL* acl, DWORD want, std::string* who) {
  ACL_SIZE_INFORMATION info{};
  if (!GetAclInformation(acl, &info, sizeof(info), AclSizeInformation)) return false;
  for (DWORD i = 0; i < info.AceCount; ++i) {
    LPVOID raw = nullptr;
    if (!GetAce(acl, i, &raw)) continue;
    auto* header = static_cast<ACE_HEADER*>(raw);
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE && header->AceType != ACCESS_DENIED_ACE_TYPE) {
      continue;
    }
    // Inherit-only ACEs bind child objects, not the object itself; Windows
    // grants Authenticated Users an inherit-only Modify on C:\ by default,
    // and counting it would flag every service whose path sits under C:\.
    if (header->AceFlags & INHERIT_ONLY_ACE) continue;
    auto* ace = reinterpret_cast<ACCESS_ALLOWED_ACE*>(raw);
    PSID sid = reinterpret_cast<PSID>(&ace->SidStart);
    const bool broad = IsWellKnownSid(sid, WinWorldSid) ||
                       IsWellKnownSid(sid, WinAuthenticatedUserSid) ||
                       IsWellKnownSid(sid, WinBuiltinUsersSid) ||
                       IsWellKnownSid(sid, WinInteractiveSid) ||
                       IsWellKnownSid(sid, WinAnonymousSid);
    if (!broad || (ace->Mask & want) == 0) continue;
    if (header->AceType == ACCESS_DENIED_ACE_TYPE) return false;
    if (who) *who = sid_label(sid);
    return true;
  }
  return false;
}

// Creating a file needs FILE_ADD_FILE. A directory-only right such as
// FILE_ADD_SUBDIRECTORY lets a user make folders, not plant an executable,
// and Windows grants it to Users on C:\ by default, so it must stay out.
constexpr DWORD kDirWriteMask = FILE_ADD_FILE | GENERIC_WRITE | GENERIC_ALL;

bool dir_broad_writable(const std::wstring& dir, std::string* who = nullptr) {
  PACL dacl = nullptr;
  PSECURITY_DESCRIPTOR sd = nullptr;
  const DWORD rc = GetNamedSecurityInfoW(const_cast<wchar_t*>(dir.c_str()), SE_FILE_OBJECT,
                                         DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl,
                                         nullptr, &sd);
  if (rc != ERROR_SUCCESS) return false;
  const bool weak = dacl != nullptr && acl_broad_grant(dacl, kDirWriteMask, who);
  if (sd) LocalFree(sd);
  return weak;
}

// ---------------------------------------------------------------- token / host

struct Host {
  int major = 0;
  int minor = 0;
  int build = 0;
  int ubr = 0;
  std::string product;
  std::string version;
  std::string edition;
  std::string install_type;
  std::string hostname;
  std::string domain;
  std::string user;
  std::string arch;
  std::string integrity;
  bool domain_joined = false;
  bool is_dc = false;
  bool is_server = false;
  bool is_admin = false;
  std::vector<std::string> privileges;
};

std::string arch_string() {
#if defined(_M_ARM64) || defined(__aarch64__)
  return "arm64";
#elif defined(_M_X64) || defined(__x86_64__)
  return "x64";
#else
  return "x86";
#endif
}

std::string integrity_level() {
  HANDLE tok = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return "unknown";
  DWORD len = 0;
  GetTokenInformation(tok, TokenIntegrityLevel, nullptr, 0, &len);
  std::string out = "unknown";
  if (len > 0) {
    std::vector<BYTE> buf(len);
    if (GetTokenInformation(tok, TokenIntegrityLevel, buf.data(), len, &len)) {
      auto* label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buf.data());
      const DWORD count = *GetSidSubAuthorityCount(label->Label.Sid);
      if (count > 0) {
        const DWORD rid = *GetSidSubAuthority(label->Label.Sid, count - 1);
        if (rid >= SECURITY_MANDATORY_SYSTEM_RID) {
          out = "system";
        } else if (rid >= SECURITY_MANDATORY_HIGH_RID) {
          out = "high";
        } else if (rid >= SECURITY_MANDATORY_MEDIUM_RID) {
          out = "medium";
        } else {
          out = "low";
        }
      }
    }
  }
  CloseHandle(tok);
  return out;
}

std::vector<std::string> token_privileges() {
  std::vector<std::string> out;
  HANDLE tok = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return out;
  DWORD len = 0;
  GetTokenInformation(tok, TokenPrivileges, nullptr, 0, &len);
  if (len > 0) {
    std::vector<BYTE> buf(len);
    if (GetTokenInformation(tok, TokenPrivileges, buf.data(), len, &len)) {
      auto* privs = reinterpret_cast<TOKEN_PRIVILEGES*>(buf.data());
      for (DWORD i = 0; i < privs->PrivilegeCount; ++i) {
        wchar_t name[128];
        DWORD name_len = 128;
        if (LookupPrivilegeNameW(nullptr, &privs->Privileges[i].Luid, name, &name_len)) {
          out.push_back(wtrim(name, name_len));
        }
      }
    }
  }
  CloseHandle(tok);
  std::sort(out.begin(), out.end());
  return out;
}

bool token_in_admins() {
  BYTE sid_buf[SECURITY_MAX_SID_SIZE];
  DWORD sid_size = sizeof(sid_buf);
  if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid_buf, &sid_size)) return false;
  BOOL member = FALSE;
  if (!CheckTokenMembership(nullptr, sid_buf, &member)) return false;
  return member != FALSE;
}

// GUIDs (lower-case, with braces) of adapters that are up right now. NetBT
// keys are named Tcpip_<GUID>; the live adapter list is the filter that keeps
// removed hardware out of the count.
std::vector<std::wstring> up_adapter_guids() {
  std::vector<std::wstring> out;
  ULONG size = 16 * 1024;
  std::vector<BYTE> buf(size);
  const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
  ULONG rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                  reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &size);
  if (rc == ERROR_BUFFER_OVERFLOW) {
    buf.resize(size);
    rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                              reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &size);
  }
  if (rc != NO_ERROR) return out;
  for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a; a = a->Next) {
    if (a->OperStatus != IfOperStatusUp || !a->AdapterName) continue;
    out.push_back(lower_w(utf8_to_wide(a->AdapterName)));
  }
  return out;
}

Host collect_host() {
  Host h;

  struct RtlOsVersionInfo {
    ULONG size;
    ULONG major;
    ULONG minor;
    ULONG build;
    ULONG platform;
    wchar_t csd[128];
  };
  RtlOsVersionInfo info{};
  info.size = sizeof(info);
  using RtlGetVersionFn = LONG(WINAPI*)(void*);
  if (const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
    auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
    if (fn) fn(&info);
  }
  h.major = static_cast<int>(info.major);
  h.minor = static_cast<int>(info.minor);
  h.build = static_cast<int>(info.build);

  const wchar_t* kCurrentVersion = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
  h.ubr = static_cast<int>(reg_dword(HKEY_LOCAL_MACHINE, kCurrentVersion, L"UBR", 0));
  h.product = wide_to_utf8(reg_sz(HKEY_LOCAL_MACHINE, kCurrentVersion, L"ProductName"));
  h.version = wide_to_utf8(reg_sz(HKEY_LOCAL_MACHINE, kCurrentVersion, L"DisplayVersion"));
  h.edition = wide_to_utf8(reg_sz(HKEY_LOCAL_MACHINE, kCurrentVersion, L"EditionID"));
  h.install_type = wide_to_utf8(reg_sz(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallationType"));

  wchar_t buf[256];
  DWORD len = 256;
  if (GetComputerNameW(buf, &len)) h.hostname = wtrim(buf, len);

  len = 256;
  if (GetComputerNameExW(ComputerNameDnsDomain, buf, &len)) h.domain = wtrim(buf, len);

  // netapi32 is on every Windows install; loading it here keeps the link list
  // unchanged and still yields the authoritative join state, which the registry
  // cannot report (the Tcpip Domain value also holds workgroup names).
  enum { kJoinDomain = 3 };
  using NetGetJoinInformationFn = DWORD(WINAPI*)(LPCWSTR, LPWSTR*, int*);
  using NetApiBufferFreeFn = DWORD(WINAPI*)(LPVOID);
  if (const HMODULE netapi = LoadLibraryW(L"netapi32.dll")) {
    auto join_fn =
        reinterpret_cast<NetGetJoinInformationFn>(GetProcAddress(netapi, "NetGetJoinInformation"));
    auto free_fn =
        reinterpret_cast<NetApiBufferFreeFn>(GetProcAddress(netapi, "NetApiBufferFree"));
    if (join_fn) {
      LPWSTR name = nullptr;
      int status = 0;
      if (join_fn(nullptr, &name, &status) == 0) {
        h.domain_joined = status == kJoinDomain;
        if (name) {
          h.domain = wide_to_utf8(name);
          if (free_fn) free_fn(name);
        }
      }
    }
    FreeLibrary(netapi);
  }
  if (h.domain.empty()) {
    len = 256;
    if (GetComputerNameExW(ComputerNameNetBIOS, buf, &len)) h.domain = wtrim(buf, len);
  }

  const std::string product_type =
      wide_to_utf8(reg_sz(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions",
                          L"ProductType"));
  h.is_dc = product_type == "LanmanNT";
  // ProductType is LanmanNT on a domain controller and ServerNT on a member
  // server; a missing value falls back to the installation type.
  h.is_server = product_type == "ServerNT" || product_type == "LanmanNT" ||
                (product_type.empty() && !h.install_type.empty() && h.install_type != "Client");

  len = 256;
  const std::string user = GetUserNameW(buf, &len) ? wtrim(buf, len) : "";
  const std::string netbios = get_env_utf8("USERDOMAIN");
  h.user = netbios.empty() ? user : netbios + "\\" + user;

  h.arch = arch_string();
  h.integrity = integrity_level();
  h.is_admin = token_in_admins();
  h.privileges = token_privileges();
  return h;
}

// ---------------------------------------------------------------- services

struct SvcRow {
  std::wstring name;
  std::wstring display;
  DWORD state = 0;
  DWORD start = 0;
  std::wstring path;
};

// A service DACL that lets Everyone / Authenticated Users / Users / INTERACTIVE
// reconfigure the service is a direct SYSTEM escalation.
bool service_dacl_weak(SC_HANDLE svc, std::string& who) {
  DWORD needed = 0;
  QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, nullptr, 0, &needed);
  if (needed == 0) return false;
  std::vector<BYTE> buf(needed);
  if (!QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, buf.data(), needed, &needed)) {
    return false;
  }
  auto* sd = reinterpret_cast<SECURITY_DESCRIPTOR*>(buf.data());
  PACL acl = nullptr;
  BOOL present = FALSE;
  BOOL defaulted = FALSE;
  if (!GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted) || !present || !acl) return false;
  return acl_broad_grant(
      acl, SERVICE_CHANGE_CONFIG | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL, &who);
}

std::vector<SvcRow> collect_services(SC_HANDLE scm) {
  std::vector<SvcRow> rows;
  DWORD needed = 0;
  DWORD count = 0;
  DWORD resume = 0;
  EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0,
                        &needed, &count, &resume, nullptr);
  if (needed == 0) return rows;

  std::vector<BYTE> buf(needed);
  resume = 0;
  count = 0;
  if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(),
                             needed, &needed, &count, &resume, nullptr)) {
    return rows;
  }
  auto* items = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
  rows.reserve(count);
  for (DWORD i = 0; i < count; ++i) {
    SvcRow row;
    if (items[i].lpServiceName) row.name = items[i].lpServiceName;
    if (items[i].lpDisplayName) row.display = items[i].lpDisplayName;
    row.state = items[i].ServiceStatusProcess.dwCurrentState;
    rows.push_back(std::move(row));
  }
  return rows;
}

void read_service_config(SC_HANDLE scm, SvcRow& row) {
  SC_HANDLE svc = OpenServiceW(scm, row.name.c_str(), SERVICE_QUERY_CONFIG | READ_CONTROL);
  if (!svc) svc = OpenServiceW(scm, row.name.c_str(), SERVICE_QUERY_CONFIG);
  if (!svc) return;
  std::vector<BYTE> buf(kServiceQueryBuffer);
  DWORD needed = 0;
  if (QueryServiceConfigW(svc, reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(buf.data()),
                          static_cast<DWORD>(buf.size()), &needed)) {
    auto* cfg = reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(buf.data());
    row.start = cfg->dwStartType;
    if (cfg->lpBinaryPathName) row.path = cfg->lpBinaryPathName;
  }
  CloseServiceHandle(svc);
}

// The classic unquoted-path hole: a space in an unquoted service path lets a
// local user plant a prefix executable in a directory they can write.
void unquoted_hits(const std::wstring& cmd, std::vector<std::wstring>& hits) {
  if (cmd.empty() || cmd[0] == L'"') return;
  for (size_t i = 0; i < cmd.size(); ++i) {
    if (cmd[i] != L' ') continue;
    const std::wstring prefix = cmd.substr(0, i);
    if (prefix.size() < 4 || prefix.find(L':') == std::wstring::npos) continue;
    const std::wstring candidate = prefix + L".exe";
    if (file_exists(candidate)) continue;
    const fs::path p(candidate);
    if (!p.has_parent_path()) continue;
    if (dir_broad_writable(p.parent_path().wstring())) {
      hits.push_back(candidate);
      return;
    }
  }
}

// ---------------------------------------------------------------- facts

struct Facts {
  bool uac_enabled = true;
  DWORD uac_consent = 5;
  DWORD filter_admin = 0;
  bool local_token_filter = false;
  bool always_install = false;
  std::string autologon_user;
  std::string autologon_password;
  bool wdigest = false;
  DWORD run_as_ppl = 0;
  DWORD lm_compat = 3;
  bool lm_compat_set = false;
  bool smb_signing_required = false;
  bool smb1 = false;
  bool llmnr = true;
  int nbtns_enabled = 0;
  bool mdns = true;
  bool rdp = false;
  bool rdp_nla = true;
  bool spooler = false;
  bool winrm = false;
  bool iis = false;
  bool firewall_off = false;
  std::string firewall_profiles;
  bool defender_off = false;
  int exclusions = 0;
  bool ps2 = false;
  bool null_session = false;
  bool laps = false;
  DWORD cached_logons = 0;
  DWORD credential_guard = 0;
  bool msdt = false;
  bool outlook = false;
  bool hyperv = false;
  bool hyperv_vsp = false;
  bool agere_modem = false;
  bool ike = false;
  bool wsus = false;
  bool sshd = false;
  bool dns_server = false;
  bool wds = false;
  bool iscsi_target = false;
  bool adcs = false;
  bool rras = false;
  bool dhcp_server = false;
  bool rasman = false;
  bool kpssvc = false;
  bool ldap = false;
  bool dotnet = false;
  bool exchange = false;
  std::vector<std::wstring> unquoted;
  std::vector<std::pair<std::wstring, std::string>> weak_services;
  std::vector<std::wstring> writable_paths;
};

bool service_running(const std::vector<SvcRow>& rows, const wchar_t* name) {
  const std::wstring want = lower_w(name);
  for (const auto& r : rows) {
    if (lower_w(r.name) == want) return r.state == SERVICE_RUNNING;
  }
  return false;
}

Facts collect_facts(const Host& h, SC_HANDLE scm, const std::vector<SvcRow>& services) {
  Facts f;
  const wchar_t* kSystem = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
  f.uac_enabled = reg_dword(HKEY_LOCAL_MACHINE, kSystem, L"EnableLUA", 1) != 0;
  f.uac_consent = reg_dword(HKEY_LOCAL_MACHINE, kSystem, L"ConsentPromptBehaviorAdmin", 5);
  f.filter_admin = reg_dword(HKEY_LOCAL_MACHINE, kSystem, L"FilterAdministratorToken", 0);
  f.local_token_filter = reg_dword(HKEY_LOCAL_MACHINE, kSystem, L"LocalAccountTokenFilterPolicy", 0) != 0;

  const wchar_t* kInstaller = L"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer";
  f.always_install = reg_dword(HKEY_LOCAL_MACHINE, kInstaller, L"AlwaysInstallElevated", 0) != 0 &&
                     reg_dword(HKEY_CURRENT_USER, kInstaller, L"AlwaysInstallElevated", 0) != 0;

  const wchar_t* kWinlogon = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
  f.autologon_user = wide_to_utf8(reg_sz(HKEY_LOCAL_MACHINE, kWinlogon, L"DefaultUserName"));
  if (reg_dword(HKEY_LOCAL_MACHINE, kWinlogon, L"AutoAdminLogon", 0) != 0) {
    f.autologon_password = wide_to_utf8(reg_sz(HKEY_LOCAL_MACHINE, kWinlogon, L"DefaultPassword"));
  }
  f.cached_logons = reg_dword(HKEY_LOCAL_MACHINE, kWinlogon, L"CachedLogonsCount", 10);

  f.wdigest = reg_dword(HKEY_LOCAL_MACHINE,
                        L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
                        L"UseLogonCredential", 0) != 0;

  const wchar_t* kLsa = L"SYSTEM\\CurrentControlSet\\Control\\Lsa";
  f.run_as_ppl = reg_dword(HKEY_LOCAL_MACHINE, kLsa, L"RunAsPPL", 0);
  f.lm_compat_set = reg_has(HKEY_LOCAL_MACHINE, kLsa, L"LmCompatibilityLevel");
  f.lm_compat = reg_dword(HKEY_LOCAL_MACHINE, kLsa, L"LmCompatibilityLevel", 3);
  f.credential_guard = reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\LSA",
                                 L"LsaCfgFlags", 0);

  const wchar_t* kLanman = L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters";
  f.smb_signing_required = reg_dword(HKEY_LOCAL_MACHINE, kLanman, L"RequireSecuritySignature", 0) != 0;
  // The SMB1 value is authoritative when present. When it is absent the server
  // stack is on by default only below 1709 (16299), where Microsoft stopped
  // installing SMBv1 by default.
  const bool smb1_server =
      reg_has(HKEY_LOCAL_MACHINE, kLanman, L"SMB1")
          ? reg_dword(HKEY_LOCAL_MACHINE, kLanman, L"SMB1", 0) != 0
          : h.build < 16299;
  // mrxsmb10 is a kernel driver, so it never shows up in the SERVICE_WIN32
  // enumeration; its Start value is the honest client-side answer.
  const wchar_t* kMrxSmb10 = L"SYSTEM\\CurrentControlSet\\Services\\mrxsmb10";
  const bool smb1_client =
      reg_key(HKEY_LOCAL_MACHINE, kMrxSmb10) &&
      reg_dword(HKEY_LOCAL_MACHINE, kMrxSmb10, L"Start", 4) != SERVICE_DISABLED;
  f.smb1 = smb1_server || smb1_client;

  f.llmnr =
      reg_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
                L"EnableMulticast", 1) != 0;

  // NetBT keeps one key per adapter GUID it has ever seen, so stale keys pile
  // up; count only adapters that are up right now, because only those answer
  // broadcasts on the wire.
  const std::vector<std::wstring> up_adapters = up_adapter_guids();
  for (const auto& iface :
       reg_subkeys(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces")) {
    if (iface.rfind(L"Tcpip_", 0) != 0) continue;
    if (std::find(up_adapters.begin(), up_adapters.end(), lower_w(iface.substr(6))) ==
        up_adapters.end()) {
      continue;
    }
    const std::wstring key =
        L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\" + iface;
    if (reg_dword(HKEY_LOCAL_MACHINE, key.c_str(), L"NetbiosOptions", 0) != 2) ++f.nbtns_enabled;
  }

  f.mdns = reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                     L"EnableMDNS", 1) != 0;

  const wchar_t* kTerminal = L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server";
  f.rdp = reg_dword(HKEY_LOCAL_MACHINE, kTerminal, L"fDenyTSConnections", 1) == 0;
  f.rdp_nla =
      reg_dword(HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
                L"UserAuthentication", 1) != 0;

  f.spooler = service_running(services, L"Spooler");
  f.winrm = service_running(services, L"WinRM");
  f.iis = service_running(services, L"W3SVC");

  const wchar_t* kFirewall = L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy";
  struct Profile {
    const wchar_t* key;
    const char* name;
  };
  const Profile profiles[] = {{L"DomainProfile", "domain"},
                              {L"StandardProfile", "private"},
                              {L"PublicProfile", "public"}};
  for (const auto& p : profiles) {
    const std::wstring key = std::wstring(kFirewall) + L"\\" + p.key;
    if (reg_dword(HKEY_LOCAL_MACHINE, key.c_str(), L"EnableFirewall", 1) == 0) {
      f.firewall_off = true;
      if (!f.firewall_profiles.empty()) f.firewall_profiles += ", ";
      f.firewall_profiles += p.name;
    }
  }

  const wchar_t* kDefenderRtp = L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection";
  f.defender_off =
      reg_dword(HKEY_LOCAL_MACHINE, kDefenderRtp, L"DisableRealtimeMonitoring", 0) != 0 ||
      reg_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender",
                L"DisableAntiSpyware", 0) != 0;
  f.exclusions = static_cast<int>(reg_value_count(
      HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths"));

  // The v2 engine can only be started with -Version 2 if its engine key still
  // reports 2.0; the key alone survives on hosts where the engine was removed.
  f.ps2 = wide_to_utf8(reg_sz(HKEY_LOCAL_MACHINE,
                              L"SOFTWARE\\Microsoft\\PowerShell\\1\\PowerShellEngine",
                              L"PowerShellVersion")) == "2.0";
  f.null_session = reg_dword(HKEY_LOCAL_MACHINE, kLanman, L"RestrictNullSessAccess", 1) == 0;

  f.laps = reg_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\LAPS") ||
           reg_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Services\\LAPS") ||
           reg_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\LAPS\\Config") ||
           file_exists(L"C:\\Program Files\\LAPS\\CSE\\AdmPwd.dll");

  const std::wstring windir = [&] {
    wchar_t buf[MAX_PATH];
    const UINT n = GetWindowsDirectoryW(buf, MAX_PATH);
    return n > 0 ? std::wstring(buf, n) : std::wstring(L"C:\\Windows");
  }();
  f.msdt = file_exists(windir + L"\\System32\\msdt.exe");
  f.outlook =
      reg_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\OUTLOOK.EXE") ||
      file_exists(L"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE") ||
      file_exists(L"C:\\Program Files (x86)\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE");

  // Component gates for CVE rules: each flag stands for the service, driver or
  // runtime the vulnerability is reached through, so a host without it stays
  // quiet. Hyper-V management (vmms) means the host runs VMs; the VSP driver
  // is the container-VM path used by Windows Sandbox and MDAG.
  f.hyperv = service_running(services, L"vmms");
  f.hyperv_vsp = file_exists(windir + L"\\System32\\drivers\\vkrnlintvsp.sys");
  f.agere_modem =
      file_exists(windir + L"\\System32\\drivers\\ltmdm64.sys") ||
      dir_has_prefix(windir + L"\\System32\\DriverStore\\FileRepository", L"ltmdm64");
  f.ike = service_running(services, L"IKEEXT");
  // WSUS registers itself under Update Services; both spellings of the key
  // exist across versions, and the service is WsusService.
  f.wsus = service_running(services, L"WsusService") ||
           reg_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Update Services\\Server\\Setup") ||
           reg_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\UpdateServices\\Server\\Setup");
  f.sshd = service_running(services, L"sshd");
  f.dns_server = service_running(services, L"DNS");
  f.wds = service_running(services, L"WDSServer");
  f.iscsi_target = service_running(services, L"WinTarget");
  f.adcs = service_running(services, L"CertSvc");
  f.rras = service_running(services, L"RemoteAccess");
  f.dhcp_server = service_running(services, L"DHCPServer");
  f.rasman = service_running(services, L"RasMan");
  f.kpssvc = service_running(services, L"KPSSVC");
  f.ldap = h.is_dc || service_running(services, L"NTDS");
  f.dotnet = reg_has(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full",
                     L"Release");
  // Exchange 2013-2019 and Subscription Edition write their install root
  // under v15; the service name catches an install whose Setup key was removed.
  f.exchange =
      reg_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\ExchangeServer\\v15\\Setup") ||
      reg_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Exchange Server\\v15\\Setup") ||
      service_running(services, L"MSExchangeIS");

  // The ACL probes answer "can a standard user write here", which is the
  // attacker's question and holds whether or not this agent is elevated.
  for (const auto& s : services) {
    std::vector<std::wstring> hits;
    unquoted_hits(s.path, hits);
    for (const auto& hit : hits) f.unquoted.push_back(hit);

    SC_HANDLE svc = OpenServiceW(scm, s.name.c_str(), READ_CONTROL);
    if (!svc) continue;
    std::string who;
    if (service_dacl_weak(svc, who)) f.weak_services.emplace_back(s.name, who);
    CloseServiceHandle(svc);
  }

  const std::string path = get_env_utf8("PATH");
  size_t start = 0;
  while (start <= path.size()) {
    const size_t end = path.find(';', start);
    const std::string part = path.substr(start, end == std::string::npos ? std::string::npos : end - start);
    if (!part.empty()) {
      const std::wstring dir = utf8_to_wide(part);
      if (file_exists(dir) && dir_broad_writable(dir)) f.writable_paths.push_back(dir);
    }
    if (end == std::string::npos) break;
    start = end + 1;
  }
  return f;
}

// ---------------------------------------------------------------- report

struct Finding {
  std::string id;
  std::string source;
  std::string name;
  std::string sev;
  std::string kind;
  std::string detail;
  std::string evidence;
  std::string action;
  std::string poc;
};

int sev_rank(const std::string& sev) {
  if (sev == "critical") return 0;
  if (sev == "high") return 1;
  if (sev == "medium") return 2;
  if (sev == "low") return 3;
  return 4;
}

// Public GitHub exploit or technique reference for each configuration check,
// verified 2026-12-20. CVE rules carry their own link in the generated table.
struct CheckPoc {
  const char* id;
  const char* url;
};

const CheckPoc kCheckPocs[] = {
    {"CFG-UAC-OFF", "https://github.com/hfiref0x/UACME"},
    {"CFG-UAC-NOPROMPT", "https://github.com/hfiref0x/UACME"},
    {"CFG-UAC-BUILTIN-ADMIN", "https://github.com/hfiref0x/UACME"},
    {"CFG-REMOTE-UAC", "https://github.com/fortra/impacket"},
    {"CFG-ALWAYSINSTALL", "https://github.com/KINGSABRI/MSI-AlwaysInstallElevated"},
    {"CFG-AUTOLOGON", "https://github.com/GhostPack/Seatbelt"},
    {"CFG-WDIGEST", "https://github.com/gentilkiwi/mimikatz"},
    {"CFG-LSASS-PPL", "https://github.com/itm4n/PPLdump"},
    {"CFG-LMCOMPAT", "https://github.com/lgandx/Responder"},
    {"CFG-SMB-SIGNING", "https://github.com/fortra/impacket"},
    {"CFG-SMB1", "https://github.com/3ndG4me/AutoBlue-MS17-010"},
    {"CFG-LLMNR", "https://github.com/lgandx/Responder"},
    {"CFG-NBTNS", "https://github.com/lgandx/Responder"},
    {"CFG-MDNS", "https://github.com/lgandx/Responder"},
    {"CFG-RDP-NLA", "https://github.com/vanhauser-thc/thc-hydra"},
    {"CFG-WINRM", "https://github.com/Hackplayers/evil-winrm"},
    {"CFG-FIREWALL", "https://github.com/fortra/impacket"},
    {"CFG-DEFENDER", "https://github.com/ionuttbara/windows-defender-remover"},
    {"CFG-DEFENDER-EXCL", "https://github.com/EspressoCake/Defender_Exclusions-BOF"},
    {"CFG-PS2", "https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell"},
    {"CFG-UNQUOTED-SVC", "https://github.com/PowerShellMafia/PowerSploit"},
    {"CFG-WEAK-SVC-ACL", "https://github.com/PowerShellMafia/PowerSploit"},
    {"CFG-PATH-WRITABLE", "https://github.com/PowerShellMafia/PowerSploit"},
    {"CFG-UNATTEND", "https://github.com/peass-ng/PEASS-ng"},
    {"CFG-LAPS", "https://github.com/leoloobeek/LAPSToolkit"},
    {"CFG-NULL-SESSION", "https://github.com/cddmp/enum4linux-ng"},
    {"CFG-CACHED-LOGONS", "https://github.com/gentilkiwi/mimikatz"},
    {"CFG-CREDGUARD", "https://github.com/gentilkiwi/mimikatz"},
    {"CFG-PRIVILEGES", "https://github.com/gtworek/Priv2Admin"},
    {"CFG-SPOOLER", "https://github.com/cube0x0/CVE-2021-1675"},
    {"CFG-OS-EOL", "https://github.com/bitsadmin/wesng"},
    {"CFG-PATCH-LAG", "https://github.com/bitsadmin/wesng"},
};

const char* check_poc(const std::string& id) {
  for (const auto& p : kCheckPocs) {
    if (id == p.id) return p.url;
  }
  return "";
}

void add(std::vector<Finding>& out, std::string id, std::string name, std::string sev,
         std::string kind, std::string detail, std::string evidence, std::string action,
         const char* source = "check", const char* poc = "") {
  std::string url = (poc != nullptr) ? poc : "";
  if (url.empty() && std::string(source) == "check") url = check_poc(id);
  out.push_back({std::move(id), source, std::move(name), std::move(sev), std::move(kind),
                 std::move(detail), std::move(evidence), std::move(action), std::move(url)});
}

// Servicing branches folded onto the key the table stores: 19041-19044 share
// 19044's updates (19045 keeps its own row), 22621/22631 are one branch, and
// 26200/26300 are one branch (both report the same FixedBuild UBR in every
// CVRF month that lists them). Anything else is its own branch.
int family_of(int build) {
  if (build >= 19041 && build <= 19044) return 19044;
  if (build >= 22621 && build <= 22631) return 22631;
  if (build >= 26200 && build <= 26300) return 26200;
  return build;
}

// The row for the host's branch, or nullptr when the vendor does not list
// that branch as affected. 6002/6003 (Server 2008 SP2 before and after the
// May 2019 servicing baseline) and 7600/7601 (Windows 7 RTM and SP1) are one
// product line each: once the baseline moved, no update shipped for the older
// build, so a host still reporting it is behind every fix on the new build.
// An explicit row for the older build wins over that fallback.
const CveFix* find_fix(const CveRule& rule, int fam) {
  int fallback = 0;
  if (fam == 6002) fallback = 6003;
  if (fam == 7600) fallback = 7601;
  const CveFix* line = nullptr;
  for (size_t i = 0; i < rule.fix_count; ++i) {
    if (rule.fixes[i].build == fam) return &rule.fixes[i];
    if (fallback != 0 && rule.fixes[i].build == fallback) line = &rule.fixes[i];
  }
  return line;
}

// Fixed UBR that applies to this host. Only branch 26100 has a scope split:
// Windows 11 24H2 is the client side, Windows Server 2025 the server side.
// 0 means the scope is not affected (never fires).
int fix_ubr(const Host& h, const CveFix& fx) {
  return (fx.build == 26100 && h.is_server) ? fx.server_ubr : fx.client_ubr;
}

// The newest CVRF month the table was built from (2026-Dec) ships security
// updates for these branches only; a host on any other branch is off the
// servicing list. The family keys resolve 22621 to 22631 and 26300 to 26200.
bool supported_branch(int fam) {
  switch (fam) {
    case 14393:  // Server 2016
    case 17763:  // Server 2019 / Windows 10 1809
    case 19044:  // Windows 10 21H2
    case 19045:  // Windows 10 22H2 (ESU)
    case 20348:  // Server 2022
    case 22631:  // Windows 11 22H2 / 23H2
    case 26100:  // Windows 11 24H2 / Server 2025
    case 26200:  // Windows 11 25H2 / 26H2
    case 28000:  // Windows 11 26H1
      return true;
    default:
      return false;
  }
}

bool precondition(const CveRule& rule, const Host& h, const Facts& f) {
  switch (rule.pre) {
    case Pre::None:
      return true;
    case Pre::Smb1:
      return f.smb1;
    case Pre::RdpLegacy:
      return f.rdp && h.major == 6 && h.minor <= 1;
    case Pre::Dc:
      return h.is_dc;
    case Pre::Spooler:
      return f.spooler;
    case Pre::Msdt:
      return f.msdt;
    case Pre::Outlook:
      return f.outlook;
    case Pre::Iis:
      return f.iis;
    case Pre::HyperV:
      return f.hyperv;
    case Pre::HyperVVsp:
      return f.hyperv_vsp;
    case Pre::Ike:
      return f.ike;
    case Pre::Wsus:
      return f.wsus;
    case Pre::Sshd:
      return f.sshd;
    case Pre::DnsServer:
      return f.dns_server;
    case Pre::Wds:
      return f.wds;
    case Pre::IscsiTarget:
      return f.iscsi_target;
    case Pre::Adcs:
      return f.adcs;
    case Pre::Rras:
      return f.rras;
    case Pre::Sstp:
      return f.rras;
    case Pre::DhcpServer:
      return f.dhcp_server;
    case Pre::Rasman:
      return f.rasman;
    case Pre::AgereModem:
      return f.agere_modem;
    case Pre::Ldap:
      return f.ldap;
    case Pre::DotNet:
      return f.dotnet;
    case Pre::Kpssvc:
      return f.kpssvc;
    case Pre::Exchange:
      return f.exchange;
  }
  return false;
}

// Verify-only rules cover products whose fixes ship outside the OS build, so
// the evidence names the component that is actually installed.
const char* verify_evidence(Pre pre) {
  switch (pre) {
    case Pre::Outlook:
      return "Outlook is installed; the Office fix ships as a separate Office update, not as a "
             "Windows build number";
    case Pre::DotNet:
      return ".NET Framework 4.x is installed; the fix ships as a separate .NET Framework update, "
             "not as a Windows build number";
    case Pre::Exchange:
      return "Exchange Server is installed; this fix is an Exchange mitigation or cumulative "
             "update, not a Windows build number";
    default:
      return "the affected component is installed; its fix is not comparable to the Windows build "
             "number";
  }
}

int newest_fix_for_family(const Host& h) {
  const int fam = family_of(h.build);
  int best = -1;
  for (const auto& rule : kCveRules) {
    for (size_t i = 0; i < rule.fix_count; ++i) {
      if (rule.fixes[i].build != fam) continue;
      const int ubr = fix_ubr(h, rule.fixes[i]);
      if (ubr > 0 && ubr > best) best = ubr;
    }
  }
  return best;
}

const char* kDangerousPrivileges[] = {
    "SeImpersonatePrivilege",   "SeAssignPrimaryTokenPrivilege", "SeTcbPrivilege",
    "SeLoadDriverPrivilege",    "SeDebugPrivilege",              "SeBackupPrivilege",
    "SeRestorePrivilege",       "SeTakeOwnershipPrivilege"};

}  // namespace

std::string exploit_scan_json() {
  const Host h = collect_host();
  const SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
  std::vector<SvcRow> services;
  if (scm) {
    services = collect_services(scm);
    for (auto& s : services) read_service_config(scm, s);
  }
  const Facts f = collect_facts(h, scm, services);
  if (scm) CloseServiceHandle(scm);

  std::vector<Finding> findings;
  std::vector<std::string> notes;

  // ------------------------------------------------------------ misconfigurations
  if (!f.uac_enabled) {
    add(findings, "CFG-UAC-OFF", "User Account Control is disabled", "high", "privesc",
        "EnableLUA=0: every process started by an administrator carries the full administrator "
        "token, so a dropped binary needs no bypass at all.",
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA=0",
        "Re-enable UAC (EnableLUA=1) and reboot.");
  } else if (f.uac_consent == 0) {
    add(findings, "CFG-UAC-NOPROMPT", "Admins elevate without a prompt", "medium", "privesc",
        "ConsentPromptBehaviorAdmin=0: an administrator's process is elevated silently, which turns "
        "any code execution in an admin session into an immediate full-token shell.",
        "ConsentPromptBehaviorAdmin=0",
        "Set ConsentPromptBehaviorAdmin back to 5 (prompt for consent).");
  }
  if (f.filter_admin == 0) {
    add(findings, "CFG-UAC-BUILTIN-ADMIN", "Built-in Administrator is not filtered by UAC", "low",
        "privesc",
        "FilterAdministratorToken=0: the built-in Administrator account runs every process with the "
        "full token instead of a filtered one.",
        "FilterAdministratorToken=0",
        "Set FilterAdministratorToken=1 where the built-in Administrator is used.");
  }
  if (f.local_token_filter) {
    add(findings, "CFG-REMOTE-UAC", "Remote local-admin logons keep the full token", "high", "lateral",
        "LocalAccountTokenFilterPolicy=1: a local administrator account that logs on over the network "
        "keeps its full token, so pass-the-hash to this host lands as a full administrator.",
        "LocalAccountTokenFilterPolicy=1",
        "Remove the value and use domain accounts for remote administration.");
  }
  if (f.always_install) {
    add(findings, "CFG-ALWAYSINSTALL", "AlwaysInstallElevated is on", "high", "privesc",
        "Both the machine and user installer policies allow MSI packages to install with SYSTEM "
        "rights; any local user can run msiexec against a crafted package.",
        "AlwaysInstallElevated=1 in HKLM and HKCU",
        "Remove AlwaysInstallElevated from both hives.");
  }
  if (!f.autologon_password.empty()) {
    add(findings, "CFG-AUTOLOGON", "Autologon stores a plaintext password", "critical", "privesc",
        "Winlogon has AutoAdminLogon=1 with a DefaultPassword value; the password is readable by any "
        "local user and by any registry backup.",
        "DefaultUserName=" + f.autologon_user + " DefaultPassword=<set>",
        "Clear DefaultPassword and AutoAdminLogon, then rotate that account's password.");
  }
  if (f.wdigest) {
    add(findings, "CFG-WDIGEST", "WDigest keeps plaintext credentials in LSASS", "high", "privesc",
        "UseLogonCredential=1: LSASS stores the cleartext password of every interactive logon, so a "
        "single LSASS read yields reusable credentials.",
        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential=1",
        "Set UseLogonCredential=0 and reboot.");
  }
  if (f.run_as_ppl == 0) {
    add(findings, "CFG-LSASS-PPL", "LSASS is not a protected process", "medium", "privesc",
        "RunAsPPL is off: an administrator (or anything holding SeDebugPrivilege) can open LSASS and "
        "dump credentials with an off-the-shelf tool.",
        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL absent or 0",
        "Enable LSA protection (RunAsPPL=1) and reboot.");
  }
  if (f.lm_compat_set && f.lm_compat < 3) {
    add(findings, "CFG-LMCOMPAT", "NTLMv1 is allowed", "medium", "lateral",
        "LmCompatibilityLevel is below 3: the host will answer NTLMv1 challenges, which are trivially "
        "relayed and cracked.",
        "LmCompatibilityLevel=" + std::to_string(f.lm_compat),
        "Set LmCompatibilityLevel=5 on domain members.");
  }
  if (!f.smb_signing_required) {
    add(findings, "CFG-SMB-SIGNING", "SMB signing is not required", "high", "lateral",
        "The SMB server accepts unsigned sessions, so a relayed NTLM authentication can be forwarded "
        "to this host and used to run commands as the relayed user.",
        "LanmanServer\\Parameters\\RequireSecuritySignature=0",
        "Require SMB signing on the server and on domain members.");
  }
  if (f.smb1) {
    add(findings, "CFG-SMB1", "SMBv1 is enabled", "medium", "lateral",
        "The SMBv1 stack is still installed, which keeps EternalBlue-class attacks and NTLM relay "
        "against legacy clients in play.",
        "LanmanServer\\Parameters\\SMB1 enabled or the mrxsmb10 client is not disabled",
        "Disable the SMBv1 feature (Disable-WindowsOptionalFeature SMB1Protocol).");
  }
  if (f.llmnr) {
    add(findings, "CFG-LLMNR", "LLMNR is enabled", "medium", "lateral",
        "Link-local multicast name resolution answers broadcast name queries; an attacker on the same "
        "segment answers them and collects NetNTLM hashes.",
        "EnableMulticast not set to 0",
        "Disable LLMNR with the DNSClient policy (EnableMulticast=0).");
  }
  if (f.nbtns_enabled > 0) {
    add(findings, "CFG-NBTNS", "NetBIOS name service is enabled", "medium", "lateral",
        "NetBIOS name resolution is active on at least one interface, giving the same poisoning path "
        "as LLMNR for legacy lookups.",
        std::to_string(f.nbtns_enabled) + " interface(s) with NetbiosOptions != 2",
        "Set NetbiosOptions=2 on every interface or disable NetBIOS over TCP/IP.");
  }
  if (f.mdns) {
    add(findings, "CFG-MDNS", "mDNS resolution is enabled", "low", "lateral",
        "Multicast DNS is on; it leaks host and service names to the local segment and can be spoofed.",
        "Dnscache\\Parameters\\EnableMDNS not set to 0",
        "Disable mDNS unless the host needs it (EnableMDNS=0).");
  }
  if (f.rdp && !f.rdp_nla) {
    add(findings, "CFG-RDP-NLA", "RDP is enabled without NLA", "high", "lateral",
        "Remote Desktop accepts connections without Network Level Authentication, so the logon screen "
        "is reachable pre-authentication and the RDP attack surface is fully exposed.",
        "fDenyTSConnections=0, RDP-Tcp\\UserAuthentication=0",
        "Require NLA on the RDP listener or disable RDP.");
  }
  if (f.winrm) {
    add(findings, "CFG-WINRM", "WinRM is running", "medium", "lateral",
        "The WinRM service is listening: valid credentials (or a relayed hash where NTLM is allowed) "
        "turn into remote command execution through PowerShell remoting.",
        "Service WinRM is running",
        "Stop WinRM where remote management is not required and restrict 5985/5986.");
  }
  if (f.firewall_off) {
    add(findings, "CFG-FIREWALL", "Windows Firewall is off", "high", "lateral",
        "At least one firewall profile is disabled, so every listening service on this host is "
        "reachable from the network.",
        "EnableFirewall=0 for profile(s): " + f.firewall_profiles,
        "Re-enable the firewall profile and allow only the ports the host needs.");
  }
  if (f.defender_off) {
    add(findings, "CFG-DEFENDER", "Defender real-time protection is off", "high", "defense",
        "Real-time protection is disabled, so dropped tooling runs without a scan.",
        "DisableRealtimeMonitoring=1 or DisableAntiSpyware=1",
        "Re-enable Defender and check who changed the policy.");
  }
  if (f.exclusions > 0) {
    add(findings, "CFG-DEFENDER-EXCL", "Defender exclusions are configured", "medium", "defense",
        "Path exclusions let anything placed in those directories run unscanned; they are a common "
        "attacker persistence trick.",
        std::to_string(f.exclusions) + " path exclusion(s)",
        "Review and remove exclusions that were not approved.");
  }
  if (f.ps2) {
    add(findings, "CFG-PS2", "PowerShell 2.0 engine is installed", "medium", "privesc",
        "The v2 engine can be started with -Version 2, which runs without the modern script-block "
        "logging and AMSI that v5 provides.",
        "HKLM\\SOFTWARE\\Microsoft\\PowerShell\\1\\PowerShellEngine exists",
        "Remove the PowerShell 2.0 engine feature.");
  }
  if (!f.unquoted.empty()) {
    std::string evidence;
    for (const auto& p : f.unquoted) {
      if (!evidence.empty()) evidence += ", ";
      evidence += wide_to_utf8(p);
    }
    add(findings, "CFG-UNQUOTED-SVC", "Unquoted service path is writable", "high", "privesc",
        "A service path contains a space without quotes and the prefix directory is writable by this "
        "user, so a planted executable runs as the service account (often SYSTEM).",
        evidence, "Quote the service binary path and remove write access from the prefix directory.");
  }
  if (!f.weak_services.empty()) {
    std::string evidence;
    for (const auto& s : f.weak_services) {
      if (!evidence.empty()) evidence += ", ";
      evidence += wide_to_utf8(s.first) + " (" + s.second + ")";
    }
    add(findings, "CFG-WEAK-SVC-ACL", "Service permissions allow reconfiguration", "high", "privesc",
        "One or more services grant SERVICE_CHANGE_CONFIG or WRITE_DAC to a broad group; the binary "
        "path can be swapped and the service restarted as its account.",
        evidence, "Restrict the service DACL to Administrators and the service account.");
  }
  if (!f.writable_paths.empty()) {
    std::string evidence;
    for (const auto& p : f.writable_paths) {
      if (!evidence.empty()) evidence += ", ";
      evidence += wide_to_utf8(p);
    }
    add(findings, "CFG-PATH-WRITABLE", "A PATH directory is writable", "medium", "privesc",
        "A directory on the system PATH accepts writes from this user, so a DLL or executable planted "
        "there is loaded by any process that resolves a name from PATH.",
        evidence, "Remove write access for non-administrators from PATH directories.");
  }
  {
    const std::wstring windir = [] {
      wchar_t buf[MAX_PATH];
      const UINT n = GetWindowsDirectoryW(buf, MAX_PATH);
      return n > 0 ? std::wstring(buf, n) : std::wstring(L"C:\\Windows");
    }();
    const std::wstring candidates[] = {
        windir + L"\\Panther\\Unattend.xml",
        windir + L"\\Panther\\Unattend\\Unattend.xml",
        windir + L"\\System32\\Sysprep\\sysprep.xml",
        windir + L"\\System32\\Sysprep\\Unattend.xml",
        windir + L"\\System32\\Sysprep\\Panther\\unattend.xml",
        L"C:\\unattend.xml"};
    for (const auto& path : candidates) {
      if (!file_exists(path)) continue;
      const std::string head = read_head(path, 256 * 1024);
      if (!contains_ci(head, "<Password>") && !contains_ci(head, "DefaultPassword")) continue;
      add(findings, "CFG-UNATTEND", "Unattended install file contains a password", "high", "privesc",
          "A sysprep/unattend answer file with a plaintext or base64 password is readable on disk; it "
          "usually belongs to a local administrator account that is reused across the image.",
          wide_to_utf8(path), "Delete the answer file after imaging and rotate the account password.");
    }
  }
  if (h.domain_joined && !f.laps) {
    add(findings, "CFG-LAPS", "LAPS is not deployed", "medium", "lateral",
        "No LAPS client or policy is present on a domain-joined host, so the local Administrator "
        "password is likely the same across the estate — one local admin hash then opens every machine.",
        "No LAPS registry policy or client DLL found",
        "Deploy Windows LAPS and rotate the local administrator password.");
  }
  if (f.null_session) {
    add(findings, "CFG-NULL-SESSION", "Null sessions are allowed", "medium", "lateral",
        "RestrictNullSessAccess=0 lets an unauthenticated connection enumerate shares, users and "
        "policy from this host.",
        "LanmanServer\\Parameters\\RestrictNullSessAccess=0",
        "Set RestrictNullSessAccess=1.");
  }
  if (h.domain_joined && f.cached_logons > 0) {
    add(findings, "CFG-CACHED-LOGONS", "Domain credentials are cached locally", "low", "privesc",
        "CachedLogonsCount is above zero, so domain password verifiers sit in the registry and can be "
        "cracked offline after a disk or registry copy.",
        "CachedLogonsCount=" + std::to_string(f.cached_logons),
        "Lower the cache to 0-2 where offline logon is not required.");
  }
  if (f.credential_guard == 0) {
    add(findings, "CFG-CREDGUARD", "Credential Guard is off", "low", "defense",
        "LSA credentials are not isolated in a virtualized container, so an LSASS compromise yields "
        "hashes and tickets directly.",
        "LsaCfgFlags=0", "Enable Credential Guard on supported editions.");
  }
  {
    std::vector<std::string> held;
    for (const char* priv : kDangerousPrivileges) {
      if (std::find(h.privileges.begin(), h.privileges.end(), priv) != h.privileges.end()) {
        held.emplace_back(priv);
      }
    }
    if (!held.empty()) {
      std::string list;
      for (const auto& p : held) {
        if (!list.empty()) list += ", ";
        list += p;
      }
      add(findings, "CFG-PRIVILEGES", "Token holds escalation-capable privileges", "high", "privesc",
          "The agent's token already carries privileges that map to known escalation paths "
          "(SeImpersonate/SeAssignPrimaryToken -> Potato, SeLoadDriver -> driver load, SeBackup/"
          "SeRestore -> registry and file access, SeDebug -> LSASS).",
          list, "Run the payload from a lower-privilege context, or use the privilege deliberately.");
    }
  }
  if (f.spooler) {
    add(findings, "CFG-SPOOLER", "Print Spooler is running", "info", "privesc",
        "The spooler is the attack surface behind PrintNightmare and the 2022 constraints-file "
        "escalation; on a host that never prints it is pure exposure.",
        "Service Spooler is running", "Disable the Spooler service where printing is not needed.");
  }

  // ------------------------------------------------------------ CVE matches
  for (const auto& rule : kCveRules) {
    if (!precondition(rule, h, f)) continue;
    std::string evidence;
    if (rule.verify) {
      // Verify-only rules cover products whose fixes ship outside the OS
      // build; the installed component is the whole finding.
      evidence = verify_evidence(rule.pre);
    } else {
      const CveFix* fx = find_fix(rule, family_of(h.build));
      if (!fx) continue;  // branch is not in the vendor's affected list
      const int fixed = fix_ubr(h, *fx);
      if (fixed <= 0 || h.ubr >= fixed) continue;
      evidence = "build " + std::to_string(h.build) + "." + std::to_string(h.ubr) +
                 " < fixed " + std::to_string(fx->build) + "." + std::to_string(fixed);
    }
    add(findings, rule.id, rule.name, rule.verify ? "low" : rule.sev, rule.kind, rule.detail,
        evidence, rule.action, "cve", rule.poc);
  }

  // ------------------------------------------------------------ support floor
  {
    const int fam = family_of(h.build);
    if (!supported_branch(fam)) {
      add(findings, "CFG-OS-EOL", "Windows build is out of support", "high", "defense",
          "This build is not in the December 2026 servicing list (MSRC CVRF): it no longer receives "
          "security fixes, and CVE findings only cover what the vendor published for the branch "
          "before it left support.",
          "build " + std::to_string(h.build) + "." + std::to_string(h.ubr) + " (branch " +
              std::to_string(fam) + ") is outside the December 2026 servicing branches",
          "Upgrade to a supported Windows release, or enroll the host in Extended Security Updates.");
    }
  }

  // ------------------------------------------------------------ patch level
  {
    const int newest = newest_fix_for_family(h);
    if (newest > h.ubr) {
      add(findings, "CFG-PATCH-LAG", "Host is behind the newest cumulative in the table", "info",
          "defense",
          "The build is older than the newest fixed build this table knows for the branch; CVE rules "
          "whose fix is above it are reported, rules below it are not.",
          "build " + std::to_string(h.build) + "." + std::to_string(h.ubr) + " < " +
              std::to_string(h.build) + "." + std::to_string(newest),
          "Install the current cumulative update for this branch.");
    }
  }

  if (!scm) {
    notes.push_back("the service control manager could not be opened; service checks were skipped");
  }

  std::stable_sort(findings.begin(), findings.end(), [](const Finding& a, const Finding& b) {
    const int sa = sev_rank(a.sev);
    const int sb = sev_rank(b.sev);
    if (sa != sb) return sa < sb;
    if (a.kind != b.kind) return a.kind < b.kind;
    return a.id < b.id;
  });

  json out;
  out["scanner"] = "strikehound-exploit-scan";
  out["version"] = 2;
  out["data_revision"] = kScanDataRevision;
  out["generated_at"] = now_ms();

  std::string os_text = h.product.empty() ? "Windows" : h.product;
  if (h.build >= 22000 && h.install_type == "Client") {
    const size_t at = os_text.find("Windows 10");
    if (at != std::string::npos) os_text.replace(at, 10, "Windows 11");
  }
  if (!h.version.empty()) os_text += " " + h.version;
  os_text += " (build " + std::to_string(h.build) + "." + std::to_string(h.ubr) + ")";

  out["host"] = {{"hostname", h.hostname},
                 {"os", os_text},
                 {"product", h.product},
                 {"version", h.version},
                 {"edition", h.edition},
                 {"install_type", h.install_type},
                 {"build", std::to_string(h.build) + "." + std::to_string(h.ubr)},
                 {"build_number", h.build},
                 {"ubr", h.ubr},
                 {"arch", h.arch},
                 {"domain", h.domain},
                 {"domain_joined", h.domain_joined},
                 {"domain_controller", h.is_dc},
                 {"server", h.is_server},
                 {"user", h.user},
                 {"admin", h.is_admin},
                 {"integrity", h.integrity},
                 {"privileges", h.privileges}};

  json counts = {{"critical", 0}, {"high", 0}, {"medium", 0}, {"low", 0}, {"info", 0}};
  json kinds = {{"privesc", 0}, {"lateral", 0}, {"defense", 0}};
  json sources = {{"cve", 0}, {"check", 0}};
  json rows = json::array();
  auto bump = [](json& j, const std::string& key) { j[key] = j[key].get<int>() + 1; };
  for (const auto& fnd : findings) {
    bump(counts, fnd.sev);
    bump(kinds, fnd.kind);
    bump(sources, fnd.source);
    rows.push_back({{"id", fnd.id},
                    {"source", fnd.source},
                    {"name", fnd.name},
                    {"sev", fnd.sev},
                    {"kind", fnd.kind},
                    {"detail", fnd.detail},
                    {"evidence", fnd.evidence},
                    {"action", fnd.action},
                    {"poc", fnd.poc}});
  }
  counts["total"] = static_cast<int>(findings.size());
  kinds["total"] = static_cast<int>(findings.size());
  sources["total"] = static_cast<int>(findings.size());

  out["summary"] = {{"severity", counts}, {"kind", kinds}, {"source", sources}};
  out["findings"] = std::move(rows);
  out["notes"] = notes;
  return out.dump(2);
}

}  // namespace rc
