#include "hound_ingest.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

#include "hound_analysis.hpp"
#include "hound_util.hpp"
#include "hound_zip.hpp"

namespace rc::hound {
namespace {

using json = nlohmann::json;

constexpr size_t kMaxZipEntries = 64;
constexpr size_t kMaxZipEntryBytes = size_t{256} << 20;
constexpr size_t kMaxZipTotalBytes = size_t{512} << 20;
constexpr size_t kMaxJsonEntries = 64;

const json* kfind(const json& obj, const char* key) {
  if (!obj.is_object()) return nullptr;
  auto it = obj.find(key);
  if (it != obj.end()) return &it.value();
  const std::string want = to_lower(key);
  for (auto i = obj.begin(); i != obj.end(); ++i) {
    if (to_lower(i.key()) == want) return &i.value();
  }
  return nullptr;
}

std::string kstr(const json& obj, const char* key) {
  const json* v = kfind(obj, key);
  if (!v || v->is_null()) return "";
  if (v->is_string()) return trim(v->get<std::string>());
  if (v->is_boolean()) return v->get<bool>() ? "true" : "false";
  if (v->is_number_integer()) return std::to_string(v->get<int64_t>());
  return "";
}

bool kbool(const json& obj, const char* key, bool def = false) {
  const json* v = kfind(obj, key);
  if (!v || v->is_null()) return def;
  if (v->is_boolean()) return v->get<bool>();
  if (v->is_number_integer()) return v->get<int64_t>() != 0;
  if (v->is_string()) {
    const std::string s = to_lower(v->get<std::string>());
    return s == "true" || s == "1" || s == "yes";
  }
  return def;
}

int ktri(const json& obj, const char* key) {
  const json* v = kfind(obj, key);
  if (!v || v->is_null()) return -1;
  if (v->is_boolean()) return v->get<bool>() ? 1 : 0;
  if (v->is_number_integer()) return v->get<int64_t>() != 0 ? 1 : 0;
  if (v->is_string()) {
    const std::string s = to_lower(v->get<std::string>());
    if (s == "true" || s == "1") return 1;
    if (s == "false" || s == "0") return 0;
  }
  return -1;
}

const json* karr(const json& obj, const char* key) {
  const json* v = kfind(obj, key);
  return v && v->is_array() ? v : nullptr;
}

const json* kobj(const json& obj, const char* key) {
  const json* v = kfind(obj, key);
  return v && v->is_object() ? v : nullptr;
}

std::string canon_id(std::string id) {
  id = trim(id);
  // SharpHound emits SIDs uppercase and GUIDs wrapped in braces uppercase.
  if (!id.empty() && id.find('@') == std::string::npos) {
    for (char& c : id) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return id;
}

std::string canon_guid(std::string g) {
  g = trim(g);
  if (g.empty()) return g;
  for (char& c : g) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  if (g.front() != '{') g = "{" + g;
  if (g.back() != '}') g += "}";
  return g;
}

std::string canon_kind(const std::string& raw) {
  const std::string k = to_lower(trim(raw));
  if (k == "user") return "User";
  if (k == "computer") return "Computer";
  if (k == "group") return "Group";
  if (k == "gpo") return "GPO";
  if (k == "ou" || k == "organizationalunit") return "OU";
  if (k == "domain") return "Domain";
  if (k == "container") return "Container";
  if (k == "adlocalgroup" || k == "localgroup") return "LocalGroup";
  if (k == "aiaca") return "AIACA";
  if (k == "rootca") return "RootCA";
  if (k == "enterpriseca") return "EnterpriseCA";
  if (k == "ntauthstore") return "NTAuthStore";
  if (k == "certtemplate") return "CertTemplate";
  if (k == "issuancepolicy") return "IssuancePolicy";
  if (k == "configuration") return "Configuration";
  if (k == "site") return "Site";
  return "Base";
}

std::string kind_from_filename(const std::string& name) {
  std::string base = name;
  const auto slash = base.find_last_of("/\\");
  if (slash != std::string::npos) base = base.substr(slash + 1);
  const auto dot = base.find('.');
  if (dot != std::string::npos) base = base.substr(0, dot);
  base = to_lower(base);
  if (base == "computers") return "Computer";
  if (base == "users") return "User";
  if (base == "groups") return "Group";
  if (base == "gpos") return "GPO";
  if (base == "ous") return "OU";
  if (base == "containers") return "Container";
  if (base == "domains") return "Domain";
  if (base == "aiacas") return "AIACA";
  if (base == "rootcas") return "RootCA";
  if (base == "enterprisecas") return "EnterpriseCA";
  if (base == "ntauthstores") return "NTAuthStore";
  if (base == "certtemplates") return "CertTemplate";
  if (base == "issuancepolicies") return "IssuancePolicy";
  return "";
}

int last_rid(const std::string& sid) {
  const auto dash = sid.find_last_of('-');
  if (dash == std::string::npos || dash + 1 >= sid.size()) return -1;
  try {
    return std::stoi(sid.substr(dash + 1));
  } catch (...) {
    return -1;
  }
}

bool highvalue_group(const std::string& sid, const std::string& upper_name) {
  if (sid == "S-1-5-32-544" || sid == "S-1-5-32-548" || sid == "S-1-5-32-549" ||
      sid == "S-1-5-32-550" || sid == "S-1-5-32-551" || sid == "S-1-5-32-552") {
    return true;
  }
  if (starts_with(sid, "S-1-5-21-")) {
    const int rid = last_rid(sid);
    if (rid == 512 || rid == 516 || rid == 518 || rid == 519 || rid == 521) return true;
  }
  static const char* kNames[] = {"DOMAIN ADMINS@",  "ENTERPRISE ADMINS@", "ADMINISTRATORS@",
                                 "DOMAIN CONTROLLERS@", "ACCOUNT OPERATORS@", "BACKUP OPERATORS@",
                                 "SERVER OPERATORS@", "PRINT OPERATORS@",  "SCHEMA ADMINS@",
                                 "ENTERPRISE KEY ADMINS@", "KEY ADMINS@",  "GROUP POLICY CREATOR OWNERS@"};
  for (const char* n : kNames) {
    if (starts_with(upper_name, n)) return true;
  }
  return false;
}

class Builder {
 public:
  explicit Builder(int64_t now) : now_(now) {}

  void add_object(const std::string& kind, const json& item) {
    const json* props_obj = kobj(item, "Properties");
    if (!props_obj) props_obj = kobj(item, "properties");
    json props = json::object();
    if (props_obj) {
      for (auto it = props_obj->begin(); it != props_obj->end(); ++it) {
        props[to_lower(it.key())] = it.value();
      }
    }

    std::string id = canon_id(kstr(item, "ObjectIdentifier"));
    if (id.empty()) id = canon_id(kstr(props, "objectid"));
    if (id.empty()) id = canon_id(kstr(props, "sid"));
    if (id.empty()) return;

    HObject o;
    o.id = id;
    o.kind = canon_kind(kind);
    o.sam = kstr(props, "samaccountname");
    o.domain = to_upper(kstr(props, "domain"));
    std::string display = kstr(props, "name");
    if (display.empty()) display = kstr(props, "displayname");
    if (display.empty()) display = o.sam;
    if (display.empty()) display = kstr(props, "cn");
    if (display.empty()) display = id;
    o.display_name = display;
    o.name = to_upper(display);
    if (o.domain.empty()) {
      const auto at = display.find('@');
      if (at != std::string::npos && at + 1 < display.size()) o.domain = to_upper(display.substr(at + 1));
    }
    if (o.kind == "Domain" && o.domain.empty()) o.domain = o.name;
    if (o.kind == "Computer") {
      o.host_key = norm_host_key(o.sam);
      if (o.host_key.empty()) o.host_key = norm_host_key(display);
      if (o.host_key.empty()) o.host_key = norm_host_key(kstr(props, "dnshostname"));
    }
    o.description = kstr(props, "description");
    o.enabled = ktri(props, "enabled");
    o.first_seen = now_;
    o.last_seen = now_;

    if (kbool(props, "highvalue") || o.kind == "Domain" ||
        (o.kind == "Computer" && kbool(props, "isdc")) ||
        (o.kind == "Group" && highvalue_group(o.id, o.name))) {
      o.highvalue = 1;
      props["highvalue"] = true;
    }
    o.props = props.dump();

    auto it = index_.find(o.id);
    if (it != index_.end()) {
      // A richer record (from the matching kind file) wins over a stub that
      // was only referenced by someone else's relationship.
      HObject& cur = objects_[it->second];
      if (cur.kind == "Base" && o.kind != "Base") cur = o;
      return;
    }
    index_.emplace(o.id, objects_.size());
    objects_.push_back(std::move(o));
    last_id_ = id;
  }

  void edge(const std::string& src_in, const std::string& dst_in, const std::string& rel,
            json props = json::object()) {
    const std::string src = canon_id(src_in);
    const std::string dst = canon_id(dst_in);
    if (src.empty() || dst.empty() || rel.empty() || src == dst) return;
    const std::string key = src + '\x1f' + dst + '\x1f' + rel;
    if (!seen_edges_.insert(key).second) return;
    HEdge e;
    e.src = src;
    e.dst = dst;
    e.rel = rel;
    e.category = edge_category(rel);
    e.props = props.dump();
    edges_.push_back(std::move(e));
  }

  void add_principal_edge(const std::string& principal_id, const std::string& principal_kind,
                          const std::string& dst, const std::string& rel, json props = json::object()) {
    const std::string p = canon_id(principal_id);
    if (p.empty()) return;
    hint(p, canon_kind(principal_kind));
    edge(p, dst, rel, std::move(props));
  }

  void hint(const std::string& id_in, const std::string& kind) {
    const std::string id = canon_id(id_in);
    if (id.empty()) return;
    auto it = hints_.find(id);
    if (it == hints_.end()) {
      hints_.emplace(id, kind);
    } else if ((it->second == "Base" || it->second.empty()) && !kind.empty() && kind != "Base") {
      it->second = kind;
    }
  }

  void put_stub_domain(const std::string& sid_in, const std::string& name_in) {
    const std::string sid = canon_id(sid_in);
    if (sid.empty()) return;
    hint(sid, "Domain");
    domain_names_[sid] = to_upper(trim(name_in));
  }

  void finish(HoundIngest& out) {
    for (const auto& [id, kind] : hints_) {
      if (index_.count(id)) continue;
      HObject o;
      o.id = id;
      o.kind = kind.empty() ? "Base" : kind;
      auto dn = domain_names_.find(id);
      if (o.kind == "Domain" && dn != domain_names_.end() && !dn->second.empty()) {
        o.display_name = dn->second;
        o.name = dn->second;
        o.domain = dn->second;
        o.highvalue = 1;
      } else {
        o.name = id;
        o.display_name = "";
      }
      o.first_seen = now_;
      o.last_seen = now_;
      index_.emplace(id, objects_.size());
      objects_.push_back(std::move(o));
    }
    out.objects = std::move(objects_);
    out.edges = std::move(edges_);
  }

 private:
  int64_t now_;
  std::vector<HObject> objects_;
  std::unordered_map<std::string, size_t> index_;
  std::vector<HEdge> edges_;
  std::unordered_set<std::string> seen_edges_;
  std::unordered_map<std::string, std::string> hints_;
  std::unordered_map<std::string, std::string> domain_names_;
  std::string last_id_;
};

void add_aces(Builder& b, const json& item, const std::string& self_id) {
  const json* aces = karr(item, "Aces");
  if (!aces) return;
  for (const auto& ace : *aces) {
    if (!ace.is_object()) continue;
    std::string principal = canon_id(kstr(ace, "PrincipalSID"));
    if (principal.empty()) principal = canon_id(kstr(ace, "sid"));
    std::string right = kstr(ace, "RightName");
    if (right.empty()) right = kstr(ace, "rightname");
    if (principal.empty() || right.empty()) continue;
    if (right == "Owner") right = "Owns";
    if (ends_with(right, "Raw")) continue;
    json props = {{"isinherited", kbool(ace, "IsInherited", kbool(ace, "inherited", false))},
                  {"isacl", true}};
    const std::string hash = kstr(ace, "InheritanceHash");
    if (!hash.empty()) props["inheritancehash"] = hash;
    b.add_principal_edge(principal, kstr(ace, "PrincipalType"), self_id, right, std::move(props));
  }
}

void add_typed_list(Builder& b, const json& item, const char* key, const std::string& self_id,
                    const std::string& rel, bool self_to_other, json extra = json::object()) {
  const json* arr = karr(item, key);
  if (!arr) return;
  for (const auto& tp : *arr) {
    if (!tp.is_object()) continue;
    std::string oid = canon_id(kstr(tp, "ObjectIdentifier"));
    if (oid.empty()) oid = canon_id(kstr(tp, "ObjectId"));
    if (oid.empty()) oid = canon_id(kstr(tp, "id"));
    if (oid.empty()) continue;
    const std::string kind = kstr(tp, "ObjectType");
    if (self_to_other) {
      b.hint(oid, canon_kind(kind));
      b.edge(self_id, oid, rel, extra);
    } else {
      b.add_principal_edge(oid, kind, self_id, rel, extra);
    }
  }
}

void add_sessions(Builder& b, const json& item, const char* key, const std::string& self_id) {
  const json* sr = kobj(item, key);
  if (!sr) return;
  const json* results = karr(*sr, "Results");
  if (!results) return;
  for (const auto& s : *results) {
    if (!s.is_object()) continue;
    std::string comp = canon_id(kstr(s, "ComputerSID"));
    if (comp.empty()) comp = canon_id(kstr(s, "ComputerId"));
    std::string user = canon_id(kstr(s, "UserSID"));
    if (user.empty()) user = canon_id(kstr(s, "UserId"));
    if (comp.empty()) comp = self_id;
    if (comp.empty() || user.empty()) continue;
    b.hint(comp, "Computer");
    b.hint(user, "User");
    b.edge(comp, user, "HasSession");
  }
}

void add_computer_details(Builder& b, const json& item, const std::string& self_id) {
  add_sessions(b, item, "Sessions", self_id);
  add_sessions(b, item, "PrivilegedSessions", self_id);
  add_sessions(b, item, "RegistrySessions", self_id);

  const json* lgs = karr(item, "LocalGroups");
  if (lgs) {
    for (const auto& lg : *lgs) {
      if (!lg.is_object()) continue;
      const std::string name = kstr(lg, "Name");
      const std::string rid = kstr(lg, "Rid");
      std::string lg_id = canon_id(kstr(lg, "ObjectIdentifier"));
      if (lg_id.empty() && !rid.empty()) lg_id = canon_id(self_id + "-" + rid);
      if (lg_id.empty()) continue;
      b.hint(lg_id, "LocalGroup");
      b.edge(lg_id, self_id, "LocalToComputer");
      const std::string lname = to_lower(name);
      std::string derived;
      if (lname == "administrators" || rid == "544") derived = "AdminTo";
      else if (lname == "remote desktop users" || rid == "555") derived = "CanRDP";
      else if (lname == "remote management users" || rid == "580") derived = "CanPSRemote";
      else if (lname == "distributed com users" || rid == "562") derived = "ExecuteDCOM";
      const json* results = karr(lg, "Results");
      if (!results) continue;
      for (const auto& tp : *results) {
        if (!tp.is_object()) continue;
        const std::string mid = canon_id(kstr(tp, "ObjectIdentifier"));
        if (mid.empty()) continue;
        const std::string mkind = canon_kind(kstr(tp, "ObjectType"));
        b.add_principal_edge(mid, mkind, lg_id, "MemberOfLocalGroup");
        if (!derived.empty()) b.edge(mid, self_id, derived);
      }
    }
  }

  const json* rights = karr(item, "UserRights");
  if (rights) {
    for (const auto& ur : *rights) {
      if (!ur.is_object()) continue;
      const std::string priv = kstr(ur, "Privilege");
      if (priv.empty()) continue;
      const json* results = karr(ur, "Results");
      if (!results) continue;
      for (const auto& tp : *results) {
        if (!tp.is_object()) continue;
        const std::string pid = canon_id(kstr(tp, "ObjectIdentifier"));
        if (pid.empty()) continue;
        json props = {{"privilege", priv}};
        b.add_principal_edge(pid, kstr(tp, "ObjectType"), self_id, priv, std::move(props));
      }
    }
  }
}

void add_links(Builder& b, const json& item, const std::string& self_id) {
  const json* links = karr(item, "Links");
  if (!links) return;
  for (const auto& l : *links) {
    if (!l.is_object()) continue;
    const std::string guid = canon_guid(kstr(l, "GUID"));
    if (guid.empty()) continue;
    b.hint(guid, "GPO");
    json props = {{"enforced", kbool(l, "IsEnforced", false)}, {"isacl", false}};
    b.edge(guid, self_id, "GPLink", std::move(props));
  }
}

void add_trusts(Builder& b, const json& item, const std::string& self_id) {
  const json* trusts = karr(item, "Trusts");
  if (!trusts) return;
  for (const auto& t : *trusts) {
    if (!t.is_object()) continue;
    std::string tid = canon_id(kstr(t, "TargetDomainSid"));
    const std::string tname = to_upper(kstr(t, "TargetDomainName"));
    if (tid.empty() && tname.empty()) continue;
    const std::string rel = kstr(t, "TrustType");
    const bool cross = rel != "ParentChild" && rel != "TreeRoot" && rel != "Forest" && rel != "";
    if (!tid.empty()) {
      b.put_stub_domain(tid, tname);
      json props = {{"isacl", false},
                    {"transitive", kbool(t, "IsTransitive", false)},
                    {"tgtdelegation", kbool(t, "TGTDelegationEnabled", false)},
                    {"trusttype", rel}};
      b.edge(self_id, tid, cross ? "CrossForestTrust" : "SameForestTrust", std::move(props));
    } else {
      b.hint(tname, "Domain");
    }
  }
}

void process_item(Builder& b, const std::string& file_kind, const json& item,
                  const json& props_for_kind) {
  if (!item.is_object()) return;
  std::string kind = file_kind;
  // v3 BloodHound.py groups all objects of one file under one key; some files
  // carry a meta type. Fall back to Properties hints when the file name is new.
  if (kind.empty()) {
    const std::string pt = kstr(props_for_kind, "objecttype");
    kind = canon_kind(pt);
  }
  const json* props = kobj(item, "Properties");
  // ObjectIdentifier is the canonical key; fall back to objectid in Properties.
  std::string oid = canon_id(kstr(item, "ObjectIdentifier"));
  if (oid.empty() && props) oid = canon_id(kstr(*props, "objectid"));
  if (oid.empty()) oid = canon_id(kstr(item, "ObjectIdentifier"));
  if (oid.empty() && props) oid = canon_id(kstr(*props, "objectid"));
  if (oid.empty()) return;

  // add_object reads ObjectIdentifier; inject fallback id into a shallow copy
  // only when the item lacks it (BloodHound.py domains have it at top level).
  json patched = item;
  if (kstr(item, "ObjectIdentifier").empty() && props) {
    patched["ObjectIdentifier"] = oid;
  }
  b.add_object(kind, patched);
  const std::string eff_kind = canon_kind(kind);

  if (const json* cb = kobj(item, "ContainedBy")) {
    const std::string pid = canon_id(kstr(*cb, "ObjectIdentifier"));
    if (!pid.empty()) {
      b.hint(pid, canon_kind(kstr(*cb, "ObjectType")));
      b.edge(pid, oid, "Contains", {{"isacl", false}});
    }
  }
  add_typed_list(b, item, "ChildObjects", oid, "Contains", true, {{"isacl", false}});
  add_aces(b, item, oid);

  if (eff_kind == "Group") {
    const json* members = karr(item, "Members");
    if (members) {
      for (const auto& m : *members) {
        if (!m.is_object()) continue;
        const std::string mid = canon_id(kstr(m, "ObjectIdentifier"));
        if (mid.empty()) continue;
        b.add_principal_edge(mid, kstr(m, "ObjectType"), oid, "MemberOf",
                             {{"isprimarygroup", false}});
      }
    }
    add_typed_list(b, item, "HasSIDHistory", oid, "HasSIDHistory", true);
  }

  if (eff_kind == "User" || eff_kind == "Computer") {
    const std::string pg = canon_id(kstr(item, "PrimaryGroupSID"));
    if (!pg.empty()) {
      b.hint(pg, "Group");
      b.edge(oid, pg, "MemberOf", {{"isprimarygroup", true}});
    }
    add_typed_list(b, item, "AllowedToDelegate", oid, "AllowedToDelegate", false);
    add_typed_list(b, item, "HasSIDHistory", oid, "HasSIDHistory", true);
  }

  if (eff_kind == "Computer") {
    add_typed_list(b, item, "AllowedToAct", oid, "AllowedToAct", true);
    add_typed_list(b, item, "DumpSMSAPassword", oid, "DumpSMSAPassword", true);
    add_computer_details(b, item, oid);
  }

  if (eff_kind == "Domain") {
    add_links(b, item, oid);
    add_trusts(b, item, oid);
  }
  if (eff_kind == "OU") {
    add_links(b, item, oid);
  }
}

bool extract_items(const json& root, const std::string& kind, std::vector<json>& items) {
  if (root.is_array()) {
    for (const auto& x : root) items.push_back(x);
    return !items.empty();
  }
  if (!root.is_object()) return false;
  if (const json* data = karr(root, "data")) {
    for (const auto& x : *data) items.push_back(x);
    return true;
  }
  if (const json* data = karr(root, "Data")) {
    for (const auto& x : *data) items.push_back(x);
    return true;
  }
  // BloodHound.py v3: {"computers": [...], "meta": {...}} (key may be usernames
  // or any plural kind name; take the first array of objects).
  static const char* kV3Keys[] = {"computers", "users", "groups", "domains", "ous", "gpos",
                                  "containers", "aiacas", "rootcas", "enterprisecas",
                                  "ntauthstores", "certtemplates", "issuancepolicies"};
  for (const char* k : kV3Keys) {
    if (const json* a = karr(root, k)) {
      for (const auto& x : *a) items.push_back(x);
      return true;
    }
  }
  (void)kind;
  return false;
}

}  // namespace

HoundIngest ingest_sharphound_zip(const std::string& zip_bytes, int64_t now_ms) {
  HoundIngest out;
  const auto entries = unzip_archive(zip_bytes, ".json", kMaxZipEntries, kMaxZipEntryBytes,
                                     kMaxZipTotalBytes);
  if (entries.empty()) {
    throw std::runtime_error("archive contains no SharpHound .json files");
  }
  Builder builder(now_ms);
  out.files_total = 0;
  for (const auto& entry : entries) {
    if (out.files_total >= kMaxJsonEntries) break;
    ++out.files_total;
    const std::string file_kind = kind_from_filename(entry.name);
    json root;
    try {
      root = json::parse(entry.data);
    } catch (...) {
      out.warnings.push_back(entry.name + ": invalid JSON");
      continue;
    }
    std::vector<json> items;
    if (!extract_items(root, file_kind, items)) {
      out.warnings.push_back(entry.name + ": no object array found");
      continue;
    }
    // Prefer meta.type when the filename did not identify the kind.
    std::string kind = file_kind;
    if (kind.empty()) {
      if (const json* meta = kobj(root, "meta")) kind = kind_from_filename(kstr(*meta, "type"));
    }
    if (kind.empty()) {
      out.warnings.push_back(entry.name + ": unknown SharpHound data type");
      continue;
    }
    for (const auto& item : items) {
      if (!item.is_object()) continue;
      process_item(builder, kind, item, item);
    }
    ++out.files_ok;
  }
  if (out.files_ok == 0) {
    throw std::runtime_error("archive contains no readable SharpHound JSON dataset" +
                             (out.warnings.empty() ? std::string() : ": " + out.warnings.front()));
  }
  builder.finish(out);
  if (out.objects.empty()) throw std::runtime_error("SharpHound archive produced no AD objects");
  return out;
}

}  // namespace rc::hound
