#include "hound_analysis.hpp"

#include <algorithm>
#include <deque>
#include <functional>
#include <queue>
#include <unordered_map>
#include <unordered_set>

#include <nlohmann/json.hpp>

#include "crypto.hpp"
#include "hound_util.hpp"

namespace rc::hound {

namespace {

using json = nlohmann::json;

// BloodHound relationship classes shared by edge categorisation, path scoring
// and object-detail control lists.
const std::unordered_set<std::string>& acl_edge_names() {
  static const std::unordered_set<std::string> k = {
      "Owns",          "GenericAll",         "GenericWrite",        "WriteDacl",
      "WriteOwner",    "AddSelf",            "GetChanges",          "GetChangesAll",
      "GetChangesInFilteredSet",             "AllExtendedRights",   "ForceChangePassword",
      "AddAllowedToAct",                     "ReadLAPSPassword",    "ReadGMSAPassword",
      "AddMember",     "WriteSPN",           "AddKeyCredentialLink", "SQLAdmin",
      "WriteAccountRestrictions",            "WriteGPLink",         "WriteAltSecurityIdentities",
      "WritePublicInformation",              "WritePKIEnrollmentFlag", "WritePKINameFlag",
      "ManageCA",      "ManageCertificates", "Enroll",              "DCSync"};
  return k;
}

const std::unordered_set<std::string>& membership_edge_names() {
  static const std::unordered_set<std::string> k = {
      "MemberOf",          "Contains",          "GPLink",          "SameForestTrust",
      "CrossForestTrust",  "SpoofSIDHistory",   "AbuseTGTDelegation", "DCFor",
      "RootCAFor",         "NTAuthStoreFor",    "HostsCAService",  "PublishedTo",
      "DelegatedEnrollmentAgent",            "LocalToComputer", "MemberOfLocalGroup"};
  return k;
}

std::string finding_id(const std::string& kind, const std::string& subject, const std::string& extra = "") {
  return sha256_hex(kind + "|" + subject + "|" + extra).substr(0, 24);
}

std::string label_of(const HObject& o) {
  const std::string s = short_label(o.kind, o.display_name, o.name, o.domain);
  return s.empty() ? o.id : s;
}

json parse_props(const HObject& o) {
  try {
    json p = json::parse(o.props);
    return p.is_object() ? p : json::object();
  } catch (...) {
    return json::object();
  }
}

json parse_edge_props(const HEdge& e) {
  try {
    json p = json::parse(e.props);
    return p.is_object() ? p : json::object();
  } catch (...) {
    return json::object();
  }
}

json evidence_step(const std::string& from, const std::string& rel, const std::string& to) {
  return json{{"from", from}, {"rel", rel}, {"to", to}};
}

}  // namespace

bool is_acl_edge(const std::string& rel) { return acl_edge_names().count(rel) > 0; }

std::string edge_category(const std::string& rel) {
  if (acl_edge_names().count(rel)) return "acl";
  if (membership_edge_names().count(rel)) return "membership";
  if (rel == "HasSession") return "session";
  return "privilege";
}

bool edge_traversable(const std::string& rel) {
  static const std::unordered_set<std::string> kNonTraversable = {
      // Structural descriptions that do not themselves grant control.
      "LocalToComputer", "DCFor", "RootCAFor", "NTAuthStoreFor", "HostsCAService",
      "PublishedTo", "DelegatedEnrollmentAgent", "SpoofSIDHistory", "AbuseTGTDelegation",
      "DumpSMSAPassword", "Enroll", "ManageCA", "ManageCertificates",
      "WritePKIEnrollmentFlag", "WritePKINameFlag", "WritePublicInformation"};
  if (kNonTraversable.count(rel)) return false;
  if (starts_with(rel, "SeDeny")) return false;
  return true;
}

int edge_weight(const std::string& rel) {
  if (is_acl_edge(rel)) return 1;
  if (rel == "HasSession" || rel == "AdminTo" || rel == "CanPSRemote" || rel == "CanRDP" ||
      rel == "ExecuteDCOM" || rel == "DCSync" || rel == "AllowedToAct" || rel == "AllowedToDelegate" ||
      rel == "ForceChangePassword" || starts_with(rel, "Se")) {
    return 1;
  }
  if (rel == "MemberOf" || rel == "LocalToComputer" || rel == "MemberOfLocalGroup") return 2;
  if (rel == "Contains" || rel == "GPLink") return 3;
  if (rel == "SameForestTrust" || rel == "CrossForestTrust") return 2;
  return 2;
}

std::string edge_explanation(const std::string& rel) {
  static const std::unordered_map<std::string, std::string> k = {
      {"MemberOf", "member of the group"},
      {"Contains", "container holds the target object"},
      {"GPLink", "GPO is linked to the target, so editing the GPO affects it"},
      {"GenericAll", "full control over the target object"},
      {"GenericWrite", "write access to the target's attributes"},
      {"WriteDacl", "can rewrite the target's permission list"},
      {"WriteOwner", "can take ownership of the target"},
      {"Owns", "is the owner of the target"},
      {"AddMember", "can add members to the target group"},
      {"AddSelf", "can add itself to the target group"},
      {"ForceChangePassword", "can reset the target account's password without knowing it"},
      {"AllExtendedRights", "holds every extended right over the target"},
      {"GetChanges", "can request directory replication changes"},
      {"GetChangesAll", "can request all directory replication changes"},
      {"DCSync", "can replicate directory secrets, including password hashes"},
      {"WriteSPN", "can write service principal names on the target account"},
      {"AddKeyCredentialLink", "can add a key credential to the target account"},
      {"WriteAccountRestrictions", "can alter logon restrictions on the target account"},
      {"ReadLAPSPassword", "can read the local administrator password of the target"},
      {"ReadGMSAPassword", "can read the managed service account password"},
      {"WriteGPLink", "can link GPOs to the target organizational unit or domain"},
      {"AllowedToDelegate", "is trusted for constrained delegation to the target"},
      {"AllowedToAct", "can obtain a service ticket acting as the target computer"},
      {"AddAllowedToAct", "can write a resource-based constrained delegation entry so a principal may act as the target"},
      {"ClaimSpecialIdentity", "can claim a special identity's privileges through group nesting"},
      {"RemoteInteractiveLogonRight", "holds the Remote Interactive Logon right on the target computer"},
      {"HasSIDHistory", "carries extra SIDs from another account or domain"},
      {"CoerceToTGT", "unconstrained delegation can coerce a domain controller into issuing a forwarded TGT"},
      {"HasSession", "has an active logon session on the target computer (credential material may be present)"},
      {"AdminTo", "is a local administrator of the target computer"},
      {"CanRDP", "can log on to the target computer through Remote Desktop"},
      {"CanPSRemote", "can run PowerShell remoting commands on the target computer"},
      {"ExecuteDCOM", "can execute code on the target computer through DCOM"},
      {"DCFor", "is a domain controller for the target domain"},
      {"LocalToComputer", "is a local group on the target computer"},
      {"MemberOfLocalGroup", "is a member of the target local group"},
      {"SameForestTrust", "trusts the target domain inside the same forest"},
      {"CrossForestTrust", "trusts the target domain across a forest boundary"},
      {"SQLAdmin", "has administrative rights on the target SQL Server"},
      {"WriteAltSecurityIdentities", "can write alternate security identities on the target account"},
  };
  auto it = k.find(rel);
  if (it != k.end()) return it->second;
  if (starts_with(rel, "Se")) return "holds the Windows privilege " + rel + " on the target computer";
  return "relationship " + rel;
}

std::vector<HFinding> compute_findings(const std::vector<HObject>& objects,
                                       const std::vector<HEdge>& edges, int64_t now) {
  std::vector<HFinding> out;
  std::unordered_map<std::string, const HObject*> by_id;
  by_id.reserve(objects.size() * 2 + 1);
  for (const auto& o : objects) by_id.emplace(o.id, &o);

  // Adjacency for the reverse BFS (who can reach this node).
  std::unordered_map<std::string, std::vector<size_t>> rev;
  for (size_t i = 0; i < edges.size(); ++i) {
    if (edge_traversable(edges[i].rel)) rev[edges[i].dst].push_back(i);
  }

  auto mk = [&](const std::string& kind, const std::string& severity, const HObject& subject,
                const std::string& title, const std::string& summary, const std::string& explanation,
                const json& evidence, const std::string& extra_key = "") {
    HFinding f;
    f.id = finding_id(kind, subject.id, extra_key);
    f.kind = kind;
    f.title = title;
    f.severity = severity;
    f.subject_id = subject.id;
    f.subject_name = label_of(subject);
    f.subject_kind = subject.kind;
    f.summary = summary;
    f.explanation = explanation;
    f.evidence = evidence.dump();
    f.created_at = now;
    out.push_back(std::move(f));
  };

  // Privileged groups: direct members that hold high-value group membership
  // or are flagged adminCount. Used to raise roast / delegation severities.
  std::unordered_set<std::string> privileged_users;
  for (const auto& e : edges) {
    if (e.rel != "MemberOf") continue;
    auto g = by_id.find(e.dst);
    if (g != by_id.end() && g->second->kind == "Group" && g->second->highvalue) {
      privileged_users.insert(e.src);
    }
  }

  std::unordered_set<std::string> dc_computers;
  for (const auto& e : edges) {
    if (e.rel == "DCFor") dc_computers.insert(e.src);
  }

  // ---- 1. Kerberoasting / 2. AS-REP roasting / 3. unconstrained delegation ----
  for (const auto& o : objects) {
    if (o.kind != "User" && o.kind != "Computer") continue;
    if (o.enabled == 0) continue;
    const json props = parse_props(o);
    const bool is_user = o.kind == "User";
    const bool adminish = privileged_users.count(o.id) > 0 || jbool(props, "admincount") ||
                          jbool(props, "highvalue");

    if (is_user) {
      const auto spns = jstr_list(props, "serviceprincipalnames");
      const bool has_spn = jbool(props, "hasspn") || !spns.empty();
      if (has_spn) {
        const bool crit = adminish;
        const std::string name = label_of(o);
        json ev = {{"service_principal_names", spns}, {"admin_count", jbool(props, "admincount")},
                   {"privileged_group_member", privileged_users.count(o.id) > 0},
                   {"sam", o.sam}, {"domain", o.domain}};
        mk("kerberoastable_user", crit ? "critical" : "high", o,
           "Kerberoastable account: " + name,
           name + " has a Service Principal Name" + (crit ? " and holds privileged access." : "."),
           "A user account with a Service Principal Name can be issued a Kerberos service ticket "
           "encrypted with the account's long-term password. An attacker who can reach the Key "
           "Distribution Center can request that ticket without prior authentication to the service "
           "and attempt offline password guessing; no lockout applies. " +
               std::string(crit
                               ? "Because this account is privileged, a recovered password would directly "
                                 "extend the attacker's control over the domain. "
                               : "") +
               "Review whether the SPN is still required, move the service to a group-managed service "
               "account with a rotated password, remove the account from privileged groups, and enforce "
               "AES with long random passwords.",
           ev);
      }
      if (jbool(props, "dontreqpreauth")) {
        const bool crit = adminish;
        const std::string name = label_of(o);
        json ev = {{"dont_require_preauth", true}, {"admin_count", jbool(props, "admincount")},
                   {"privileged_group_member", privileged_users.count(o.id) > 0},
                   {"sam", o.sam}, {"domain", o.domain}};
        mk("asrep_roastable_user", crit ? "critical" : "high", o,
           "AS-REP roastable account: " + name,
           name + " does not require Kerberos pre-authentication.",
           "With Kerberos pre-authentication disabled, anyone can send an authentication request for "
           "this account and receive an encrypted response that is not protected by a prior proof of "
           "knowledge. That response can be attacked offline to recover the account password without "
           "triggering lockout. Re-enable pre-authentication on the account and rotate its password, "
           "especially if it is privileged or its password is old.",
           ev);
      }
    }

    if (jbool(props, "unconstraineddelegation") && dc_computers.count(o.id) == 0) {
      const std::string name = label_of(o);
      json ev = {{"unconstrained_delegation", true}, {"domain", o.domain}};
      mk("unconstrained_delegation", is_user && adminish ? "critical" : "high", o,
         "Unconstrained delegation: " + name,
         name + " is trusted for unconstrained Kerberos delegation.",
         "A host or account configured for unconstrained delegation receives a forwarded Ticket-Granting "
         "Ticket whenever a user authenticates to it, and stores that ticket in memory. An attacker "
         "controlling this object (or able to coerce authentication to it) can capture delegated "
         "credentials and impersonate any user who connected, including domain administrators. Restrict "
         "delegation to specific services with constrained or resource-based constrained delegation, "
         "and mark sensitive accounts as not delegatable.",
         ev);
    }
  }

  // ---- 4. DCSync rights ----
  {
    std::unordered_set<std::string> seen;
    for (const auto& e : edges) {
      if (e.rel != "DCSync") continue;
      auto s = by_id.find(e.src);
      auto d = by_id.find(e.dst);
      if (s == by_id.end() || d == by_id.end()) continue;
      if (dc_computers.count(e.src)) continue;
      const std::string upper = s->second->name;
      if (starts_with(upper, "DOMAIN CONTROLLERS@") || starts_with(upper, "ENTERPRISE DOMAIN CONTROLLERS@") ||
          starts_with(upper, "READ-ONLY DOMAIN CONTROLLERS@") || upper.find("DOMAIN CONTROLLERS@") != std::string::npos) {
        continue;
      }
      const std::string key = e.src + "|" + e.dst;
      if (!seen.insert(key).second) continue;
      json ev = {{"principal_id", e.src}, {"principal_name", label_of(*s->second)},
                 {"principal_kind", s->second->kind}, {"domain_id", e.dst},
                 {"domain", label_of(*d->second)}, {"edge", "DCSync"},
                 {"derived_from", jstr(parse_edge_props(e), "derived_from")}};
      mk("dcsync_rights", "critical", *s->second,
         "DCSync-capable principal: " + label_of(*s->second),
         label_of(*s->second) + " holds directory replication rights over " + label_of(*d->second) + ".",
         "The replication rights (GetChanges together with GetChangesAll, or an equivalent blanket "
         "extended right) allow this principal to ask a domain controller for directory replication "
         "data. That data includes the password hashes of every account in the domain, including the "
         "krbtgt account, which is enough to forge authentication tickets and take over the domain. "
         "Only domain controllers and a small set of approved service accounts should hold these "
         "rights; remove the ACE from this principal and investigate why it was granted.",
         ev, e.dst);
    }
  }

  // ---- 5. SID history ----
  for (const auto& e : edges) {
    if (e.rel != "HasSIDHistory") continue;
    auto s = by_id.find(e.src);
    if (s == by_id.end()) continue;
    auto d = by_id.find(e.dst);
    json ev = {{"sid_history_target", e.dst},
               {"target_name", d != by_id.end() ? label_of(*d->second) : e.dst}};
    mk("sid_history", "medium", *s->second, "SID history present: " + label_of(*s->second),
       label_of(*s->second) + " carries SID history from " +
           (d != by_id.end() ? label_of(*d->second) : e.dst) + ".",
       "SID history lets an account retain access from a previous domain or migration. If the extra "
       "SID belongs to a privileged group in another domain, this account inherits that group's "
       "permissions across trust boundaries. Verify the migration left the SID history intentionally "
       "and remove it when the cutover is complete.",
       ev);
  }

  // ---- 6. Shortest paths to high-value targets (reverse BFS, bounded) ----
  {
    constexpr int kMaxHops = 4;
    constexpr size_t kMaxPathFindings = 250;
    const bool graph_sane = objects.size() <= 200000 && edges.size() <= 2000000;
    if (graph_sane) {
      std::unordered_map<std::string, int> dist;
      std::unordered_map<std::string, size_t> next_edge;
      std::unordered_map<std::string, std::string> target_of;
      std::deque<std::string> q;
      for (const auto& o : objects) {
        if (o.kind == "Domain" || (o.highvalue && o.kind == "Group")) {
          dist[o.id] = 0;
          target_of[o.id] = o.id;
          q.push_back(o.id);
        }
      }
      while (!q.empty()) {
        const std::string u = q.front();
        q.pop_front();
        const int du = dist[u];
        if (du >= kMaxHops) continue;
        auto rit = rev.find(u);
        if (rit == rev.end()) continue;
        for (const size_t ei : rit->second) {
          const HEdge& e = edges[ei];
          if (e.src == u) continue;
          if (dist.find(e.src) == dist.end()) {
            dist[e.src] = du + 1;
            next_edge[e.src] = ei;
            target_of[e.src] = target_of[u];
            q.push_back(e.src);
          }
        }
      }

      struct Cand {
        const HObject* obj;
        int hops;
      };
      std::vector<Cand> cands;
      for (const auto& o : objects) {
        if (o.kind != "User") continue;
        if (o.highvalue) continue;
        if (o.enabled == 0) continue;
        auto it = dist.find(o.id);
        if (it == dist.end() || it->second < 1 || it->second > kMaxHops) continue;
        cands.push_back(Cand{&o, it->second});
      }
      std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) {
        if (a.hops != b.hops) return a.hops < b.hops;
        return a.obj->name < b.obj->name;
      });
      const size_t cap = std::min(cands.size(), kMaxPathFindings);
      for (size_t i = 0; i < cap; ++i) {
        const HObject& u = *cands[i].obj;
        json hops = json::array();
        std::string cur = u.id;
        int guard = 0;
        while (target_of.count(cur) && target_of[cur] != cur && guard < 16) {
          auto ne = next_edge.find(cur);
          if (ne == next_edge.end()) break;
          const HEdge& e = edges[ne->second];
          auto dst = by_id.find(e.dst);
          hops.push_back(evidence_step(label_of(*by_id.at(cur)) + " (" + cur + ")", e.rel,
                                       (dst != by_id.end() ? label_of(*dst->second) : e.dst) +
                                           " (" + e.dst + ")"));
          cur = e.dst;
          ++guard;
        }
        if (hops.empty()) continue;
        auto tgt = by_id.find(target_of[u.id]);
        const std::string tname = tgt != by_id.end() ? label_of(*tgt->second) : target_of[u.id];
        json ev = {{"target_id", target_of[u.id]}, {"target_name", tname},
                   {"hops", hops}, {"length", static_cast<int>(hops.size())}};
        mk("admin_path_to_highvalue", cands[i].hops <= 2 ? "high" : "medium", u,
           "Privilege path to " + tname + ": " + label_of(u),
           label_of(u) + " reaches " + tname + " in " + std::to_string(hops.size()) + " hops.",
           "The stored relationships connect this enabled user account to the high-value object " +
               tname + " through " + std::to_string(hops.size()) +
               " traversable hop(s). Each hop is a group membership, permission, session or ACL right "
               "that an adversary could chain to move from a standard account toward privileged "
               "control. Treat the chain as a review lead: confirm each link is intentional, remove "
               "unnecessary memberships and delegated rights, and enforce least privilege on the "
               "first hop. The path is reported for explanation only; nothing was executed.",
           ev, target_of[u.id]);
      }
    }
  }

  std::sort(out.begin(), out.end(), [](const HFinding& a, const HFinding& b) {
    auto rank = [](const std::string& s) {
      if (s == "critical") return 0;
      if (s == "high") return 1;
      if (s == "medium") return 2;
      if (s == "low") return 3;
      return 4;
    };
    if (rank(a.severity) != rank(b.severity)) return rank(a.severity) < rank(b.severity);
    if (a.kind != b.kind) return a.kind < b.kind;
    return a.subject_name < b.subject_name;
  });
  return out;
}

std::vector<GraphPath> find_paths(const std::vector<HObject>& objects,
                                  const std::vector<HEdge>& edges, const std::string& source,
                                  const std::string& target, int max_depth, int max_paths) {
  std::vector<GraphPath> result;
  if (source.empty() || target.empty() || source == target) return result;
  max_depth = std::clamp(max_depth, 1, 16);
  max_paths = std::clamp(max_paths, 1, 12);

  std::unordered_map<std::string, const HObject*> by_id;
  by_id.reserve(objects.size() * 2 + 1);
  for (const auto& o : objects) by_id.emplace(o.id, &o);
  if (!by_id.count(source) || !by_id.count(target)) return result;

  std::vector<std::vector<size_t>> adj;
  std::unordered_map<std::string, size_t> idx;
  for (size_t i = 0; i < objects.size(); ++i) idx.emplace(objects[i].id, i);
  adj.resize(objects.size());
  for (size_t i = 0; i < edges.size(); ++i) {
    if (!edge_traversable(edges[i].rel)) continue;
    auto s = idx.find(edges[i].src);
    auto d = idx.find(edges[i].dst);
    if (s == idx.end() || d == idx.end()) continue;
    adj[s->second].push_back(i);
  }
  for (auto& list : adj) {
    std::sort(list.begin(), list.end(), [&](size_t a, size_t b) {
      if (edges[a].dst != edges[b].dst) return edges[a].dst < edges[b].dst;
      return edges[a].rel < edges[b].rel;
    });
  }

  const size_t sidx = idx[source];
  const size_t tidx = idx[target];
  std::vector<int> dist(objects.size(), -1);
  std::deque<size_t> q;
  dist[sidx] = 0;
  q.push_back(sidx);
  size_t expanded = 0;
  constexpr size_t kMaxExpand = 400000;
  while (!q.empty() && expanded < kMaxExpand) {
    const size_t u = q.front();
    q.pop_front();
    ++expanded;
    if (dist[u] >= max_depth) continue;
    for (const size_t ei : adj[u]) {
      const size_t v = idx[edges[ei].dst];
      if (dist[v] != -1) continue;
      dist[v] = dist[u] + 1;
      q.push_back(v);
    }
  }
  if (dist[tidx] < 0) return result;
  const int best = dist[tidx];

  // Enumerate all shortest paths along the BFS DAG (bounded exploration).
  std::vector<GraphPath> found;
  std::vector<size_t> cur_edges;
  size_t steps = 0;
  constexpr size_t kMaxDfs = 60000;
  std::function<void(size_t)> dfs = [&](size_t u) {
    if (steps++ > kMaxDfs || found.size() >= static_cast<size_t>(max_paths) * 6) return;
    if (u == tidx) {
      GraphPath p;
      p.target_id = target;
      auto tgt = by_id.find(target);
      p.target_name = tgt != by_id.end() ? label_of(*tgt->second) : target;
      p.target_kind = tgt != by_id.end() ? tgt->second->kind : "";
      p.hops = static_cast<int>(cur_edges.size());
      p.score = 0;
      p.node_ids.push_back(source);
      for (const size_t ei : cur_edges) {
        p.edges.push_back(edges[ei]);
        p.score += edge_weight(edges[ei].rel);
        p.node_ids.push_back(edges[ei].dst);
      }
      for (const auto& e : p.edges) {
        auto a = by_id.find(e.src);
        auto b = by_id.find(e.dst);
        const std::string an = a != by_id.end() ? label_of(*a->second) : e.src;
        const std::string bn = b != by_id.end() ? label_of(*b->second) : e.dst;
        p.narrative.push_back(an + " -[" + e.rel + "]-> " + bn + ": " + edge_explanation(e.rel));
      }
      found.push_back(std::move(p));
      return;
    }
    if (dist[u] >= best) return;
    for (const size_t ei : adj[u]) {
      const size_t v = idx[edges[ei].dst];
      if (dist[v] != dist[u] + 1 || dist[v] > best) continue;
      cur_edges.push_back(ei);
      dfs(v);
      cur_edges.pop_back();
    }
  };
  dfs(sidx);

  std::sort(found.begin(), found.end(), [](const GraphPath& a, const GraphPath& b) {
    if (a.score != b.score) return a.score < b.score;
    return a.node_ids < b.node_ids;
  });
  if (found.size() > static_cast<size_t>(max_paths)) found.resize(static_cast<size_t>(max_paths));
  return found;
}

}  // namespace rc::hound
