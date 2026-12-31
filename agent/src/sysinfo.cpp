#include "sysinfo.hpp"

// winsock2 before windows.h: mingw's iptypes.h only declares
// IP_ADAPTER_ADDRESSES / GAA_FLAG_* when _WINSOCK2API_ is already defined.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ipifcons.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "winutil.hpp"

namespace rc {

namespace {

struct RtlOsVersionInfo {
  ULONG size;
  ULONG major;
  ULONG minor;
  ULONG build;
  ULONG platform;
  wchar_t csd[128];
};

std::wstring os_string() {
  RtlOsVersionInfo info{};
  info.size = sizeof(info);
  using RtlGetVersionFn = LONG(WINAPI*)(void*);
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll) {
    auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
    if (fn) fn(&info);
  }

  std::wstring name = L"Windows";
  if (info.major == 10 && info.build >= 22000) {
    name += L" 11";
  } else if (info.major == 10) {
    name += L" 10";
  } else if (info.major == 6 && info.minor == 3) {
    name += L" 8.1";
  } else if (info.major == 6 && info.minor == 2) {
    name += L" 8";
  } else if (info.major == 6 && info.minor == 1) {
    name += L" 7";
  } else if (info.major > 0) {
    name += L" " + std::to_wstring(info.major) + L"." + std::to_wstring(info.minor);
  }
  if (info.build) name += L" (build " + std::to_wstring(info.build) + L")";
  return name;
}

std::string arch_string() {
#if defined(_M_ARM64) || defined(__aarch64__)
  return "arm64";
#elif defined(_M_X64) || defined(__x86_64__)
  return "x64";
#else
  return "x86";
#endif
}

std::wstring get_name(BOOL(WINAPI* fn)(LPWSTR, LPDWORD), bool includes_null) {
  wchar_t buf[256];
  DWORD len = 256;
  if (!fn(buf, &len)) return L"";
  if (includes_null && len > 0) --len;
  return std::wstring(buf, len);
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

int parent_pid() {
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return 0;
  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  int ppid = 0;
  const DWORD me = GetCurrentProcessId();
  if (Process32FirstW(snap, &pe)) {
    do {
      if (pe.th32ProcessID == me) {
        ppid = static_cast<int>(pe.th32ParentProcessID);
        break;
      }
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
  return ppid;
}

nlohmann::json local_ips() {
  ULONG size = 0;
  // GAA_FLAG_INCLUDE_GATEWAYS is what populates FirstGatewayAddress; without it
  // there is no way to tell the LAN adapter apart from virtual ones.
  const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                      GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
  GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &size);
  nlohmann::json out = nlohmann::json::array();
  if (size == 0) return out;

  std::vector<BYTE> buf(size);
  auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
  if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, addrs, &size) != NO_ERROR) return out;

  // A gateway only marks the routed adapter when its next hop is a real IPv4
  // address. Wintun-based VPN clients install a pseudo 0.0.0.0/0 route whose
  // next hop is 0.0.0.0 with a tiny metric; counting that as routed would put
  // the tunnel's 10.x/32 address ahead of the physical LAN address on every
  // screen.
  auto has_real_ipv4_gateway = [](const IP_ADAPTER_ADDRESSES* a) {
    for (auto* g = a->FirstGatewayAddress; g; g = g->Next) {
      const SOCKET_ADDRESS& sa = g->Address;
      if (!sa.lpSockaddr || sa.lpSockaddr->sa_family != AF_INET) continue;
      const auto* sin = reinterpret_cast<const sockaddr_in*>(sa.lpSockaddr);
      const uint32_t ip = ntohl(sin->sin_addr.s_addr);
      if (ip == 0) continue;                            // 0.0.0.0 pseudo gateway
      if ((ip & 0xffff0000u) == 0xa9fe0000u) continue;  // 169.254.x.x APIPA
      return true;
    }
    return false;
  };

  // Lower tier wins; Ipv4Metric breaks ties inside a tier. Tier 0 is the
  // address every screen shows as the PC's local IP: a live Ethernet/Wi-Fi
  // adapter with a real IPv4 gateway. Virtual and VPN adapters only lead
  // when no physical adapter can.
  struct Addr {
    int tier;
    ULONG metric;
    std::string value;
  };
  std::vector<Addr> ranked;
  auto add = [&ranked](int tier, ULONG metric, const std::string& value) {
    for (auto& x : ranked) {
      if (x.value != value) continue;
      if (tier < x.tier || (tier == x.tier && metric < x.metric)) {
        x.tier = tier;
        x.metric = metric;
      }
      return;
    }
    ranked.push_back({tier, metric, value});
  };

  for (auto* a = addrs; a; a = a->Next) {
    // Only interfaces that are actually up carry a local address; a
    // disconnected adapter keeps a stale lease that is not reachable.
    if (a->OperStatus != IfOperStatusUp) continue;
    const bool physical =
        a->IfType == IF_TYPE_ETHERNET_CSMACD || a->IfType == IF_TYPE_IEEE80211;
    // PPP/tunnel/proprietary-virtual cover VPN clients (Wintun, TAP, Tailscale)
    // and emulation layers; they are not the box's LAN NIC.
    const bool tunnel = a->IfType == IF_TYPE_PPP || a->IfType == IF_TYPE_TUNNEL ||
                        a->IfType == IF_TYPE_PROP_VIRTUAL;
    const bool gateway = has_real_ipv4_gateway(a);

    for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
      if (!u->Address.lpSockaddr) continue;
      const int family = u->Address.lpSockaddr->sa_family;
      if (family != AF_INET && family != AF_INET6) continue;
      char host[NI_MAXHOST] = {0};
      if (getnameinfo(u->Address.lpSockaddr, u->Address.iSockaddrLength, host, sizeof(host),
                      nullptr, 0, NI_NUMERICHOST) != 0) {
        continue;
      }
      const std::string s(host);
      if (s.rfind("127.", 0) == 0 || s == "::1" || s == "::" || s == "0.0.0.0" ||
          s.rfind("fe80:", 0) == 0 || s.rfind("169.254.", 0) == 0) {
        continue;
      }
      int tier;
      if (family == AF_INET) {
        if (physical && gateway) tier = 0;
        else if (!tunnel && gateway) tier = 1;
        else if (physical) tier = 2;
        else if (!tunnel) tier = 3;
        else tier = 4;  // live VPN/PPP address: usable, but never the LAN IP
      } else {
        tier = tunnel ? 6 : 5;
      }
      add(tier, a->Ipv4Metric, s);
    }
  }

  std::stable_sort(ranked.begin(), ranked.end(), [](const Addr& x, const Addr& y) {
    if (x.tier != y.tier) return x.tier < y.tier;
    return x.metric < y.metric;
  });
  for (const auto& r : ranked) out.push_back(r.value);
  return out;
}

std::string dns_domain() {
  DWORD size = 0;
  GetComputerNameExW(ComputerNameDnsDomain, nullptr, &size);
  if (size == 0) return "";
  std::wstring buf(size, L'\0');
  if (!GetComputerNameExW(ComputerNameDnsDomain, buf.data(), &size)) return "";
  buf.resize(size);
  return wide_to_utf8(buf);
}

}  // namespace

SysInfo collect_sysinfo() {
  SysInfo si;
  si.hostname = wide_to_utf8(get_name(GetComputerNameW, false));
  const std::string user = wide_to_utf8(get_name(GetUserNameW, true));
  // USERDOMAIN is the NetBIOS name, which equals the hostname on a workgroup
  // box. The DNS domain is the real domain (local.optiiu.com) and is what the
  // dashboard shows; the account keeps its NetBIOS prefix.
  const std::string netbios = get_env_utf8("USERDOMAIN");
  const std::string dns = dns_domain();
  si.domain = dns.empty() ? netbios : dns;
  si.username = netbios.empty() ? user : netbios + "\\" + user;
  si.os = wide_to_utf8(os_string());
  si.arch = arch_string();
  si.integrity = integrity_level();
  si.ips = local_ips();
  si.pid = static_cast<int>(GetCurrentProcessId());
  si.ppid = parent_pid();
  si.uptime_ms = static_cast<int64_t>(GetTickCount64());
  return si;
}

nlohmann::json sysinfo_json() {
  const SysInfo si = collect_sysinfo();
  return {{"hostname", si.hostname},
          {"username", si.username},
          {"domain", si.domain},
          {"os", si.os},
          {"arch", si.arch},
          {"integrity", si.integrity},
          {"ips", si.ips},
          {"pid", si.pid},
          {"ppid", si.ppid},
          {"uptime_ms", si.uptime_ms}};
}

std::string whoami_text() {
  const SysInfo si = collect_sysinfo();
  std::string out = "user:      " + si.username + "\n";
  out += "host:      " + si.hostname + "\n";
  out += "integrity: " + si.integrity + "\n";
  out += "pid:       " + std::to_string(si.pid) + " (ppid " + std::to_string(si.ppid) +
         ")\n";

  HANDLE tok = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
    out += "privileges: <token open failed>\n";
    return out;
  }

  DWORD len = 0;
  GetTokenInformation(tok, TokenPrivileges, nullptr, 0, &len);
  out += "privileges:\n";
  if (len > 0) {
    std::vector<BYTE> buf(len);
    if (GetTokenInformation(tok, TokenPrivileges, buf.data(), len, &len)) {
      auto* privs = reinterpret_cast<TOKEN_PRIVILEGES*>(buf.data());
      for (DWORD i = 0; i < privs->PrivilegeCount; ++i) {
        wchar_t name[128] = {0};
        DWORD name_len = 128;
        std::wstring label = L"?";
        if (LookupPrivilegeNameW(nullptr, &privs->Privileges[i].Luid, name, &name_len)) {
          label.assign(name, name_len);
        }
        const DWORD attrs = privs->Privileges[i].Attributes;
        const char* state = (attrs & SE_PRIVILEGE_ENABLED) ? "enabled" : "disabled";
        out += "  " + wide_to_utf8(label) + "  [" + state + "]\n";
      }
    }
  }
  CloseHandle(tok);
  return out;
}

}  // namespace rc
