#include "beacon.hpp"

#include <chrono>
#include <cstring>

#include "crypto.hpp"
#include "util.hpp"

namespace rc {

namespace {

constexpr size_t kMaxResultText = 512 * 1024;
constexpr size_t kMaxResultB64 = 4 * 1024 * 1024;

nlohmann::json parse_args(const std::string& s) {
  if (s.empty()) return nlohmann::json::object();
  try {
    auto j = nlohmann::json::parse(s);
    return j.is_object() ? j : nlohmann::json::object();
  } catch (...) {
    return nlohmann::json::object();
  }
}

}  // namespace

BeaconEngine::BeaconEngine(Store& store) : store_(store) {}

void BeaconEngine::notify() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    ++generation_;
  }
  cv_.notify_all();
}

std::vector<Task> BeaconEngine::wait_tasks(const std::string& sid, int wait_ms) {
  using namespace std::chrono;
  const auto deadline = steady_clock::now() + milliseconds(wait_ms);
  for (;;) {
    auto tasks = store_.claim_tasks(sid, 16);
    if (!tasks.empty()) return tasks;
    if (wait_ms <= 0 || steady_clock::now() >= deadline) return {};
    std::unique_lock<std::mutex> lk(mu_);
    cv_.wait_for(lk, milliseconds(250));
  }
}

std::string BeaconEngine::handle(const std::string& blob, const std::string& ip,
                                 const std::string& transport, int wait_ms) {
  if (blob.size() < kFrameOverhead || blob.size() > kMaxPlaintext + kFrameOverhead) {
    return {};
  }
  if (std::memcmp(blob.data(), kMagic, sizeof(kMagic)) != 0) return {};

  const auto type = static_cast<uint8_t>(blob[4]);
  if (type == static_cast<uint8_t>(FrameType::Hello)) {
    return handle_hello(blob, ip, transport);
  }

  Sid sid{};
  std::memcpy(sid.data(), blob.data() + 5, sid.size());
  const std::string sid_hex = sid_to_hex(sid);

  auto sess = store_.get_session(sid_hex);
  if (!sess) return {};

  auto payload = store_.payload_by_tag(sess->payload_tag);
  if (!payload) return {};
  const auto key = hex_decode(payload->psk);
  if (key.size() != 32) return {};

  std::string err;
  auto frame = frame_open(key, blob, &err);
  if (!frame) {
    store_.add_event("agent:" + sid_hex, "proto_reject", err);
    return {};
  }
  if (frame->type != FrameType::Beacon) return {};

  if (!sess->alive) {
    // Locked by operator disconnect. A beacon that still arrives means the
    // agent was asleep past the ack deadline and missed the disconnect task:
    // answer with a synthetic disconnect so it terminates instead of looping
    // on rejected beacons as a zombie process. last_seen stays frozen.
    const nlohmann::json forced = {
        {"tasks", nlohmann::json::array({{{"id", random_uuid()},
                                          {"type", "disconnect"},
                                          {"args", nlohmann::json::object()}}})},
        {"config", {{"sleep", sess->sleep_s}, {"jitter", sess->jitter}}},
        {"server_time", now_ms()}};
    auto out = frame_build(key, FrameType::Task, sid, forced.dump(), &err);
    if (!out) return {};
    store_.add_event("system", "session_lock_enforced",
                     "sid=" + sid_hex + " delivered disconnect to late beacon");
    return *out;
  }

  nlohmann::json body;
  try {
    body = nlohmann::json::parse(frame->payload);
  } catch (...) {
    store_.add_event("agent:" + sid_hex, "proto_reject", "bad beacon json");
    return {};
  }

  bool closing = false;
  if (body.contains("results") && body["results"].is_array()) {
    for (const auto& r : body["results"]) {
      if (!r.is_object()) continue;
      const std::string id = r.value("id", "");
      if (id.empty()) continue;
      if (auto prior = store_.get_task(id);
          prior && (prior->type == "selfdestruct" || prior->type == "exit" ||
                    prior->type == "disconnect" || prior->type == "resume")) {
        // The agent exits or restarts right after this flush; do not hold
        // its last beacon open in the task long-poll.
        closing = true;
      }
      const bool ok = r.value("ok", true);
      std::string out = r.value("output", "");
      std::string e = r.value("error", "");
      const bool b64 = r.value("b64", false);
      if (!ok && e.empty()) e = "agent reported failure";
      if (b64) {
        if (out.size() > kMaxResultB64) out.resize(kMaxResultB64);
        out.insert(0, "b64:");
      } else if (out.size() > kMaxResultText) {
        out.resize(kMaxResultText);
      }
      store_.complete_task_for(sid_hex, id, out, e);
    }
  }

  if (body.contains("meta") && body["meta"].is_object()) {
    const auto& meta = body["meta"];
    if (meta.contains("sleep") && meta["sleep"].is_number_integer()) {
      const int s = meta["sleep"].get<int>();
      const int jit = meta.value("jitter", sess->jitter);
      if (s >= 1 && s <= 3600 && jit >= 0 && jit <= 90) {
        store_.set_session_config(sid_hex, s, jit);
      }
    }
  }

  store_.touch_session(sid_hex, ip);

  std::vector<Task> tasks;
  if (!closing) tasks = wait_tasks(sid_hex, wait_ms);

  auto fresh = store_.get_session(sid_hex);
  const int sleep_s = fresh ? fresh->sleep_s : sess->sleep_s;
  const int jitter = fresh ? fresh->jitter : sess->jitter;

  nlohmann::json arr = nlohmann::json::array();
  for (const auto& t : tasks) {
    arr.push_back({{"id", t.id}, {"type", t.type}, {"args", parse_args(t.args)}});
  }
  const nlohmann::json resp = {{"tasks", arr},
                               {"config", {{"sleep", sleep_s}, {"jitter", jitter}}},
                               {"server_time", now_ms()}};

  auto out = frame_build(key, FrameType::Task, sid, resp.dump(), &err);
  if (!out) {
    store_.add_event("agent:" + sid_hex, "proto_error", err);
    return {};
  }
  return *out;
}

std::string BeaconEngine::handle_hello(const std::string& blob, const std::string& ip,
                                       const std::string& transport) {
  const std::string tag =
      hex_encode(reinterpret_cast<const uint8_t*>(blob.data() + 5), 8);

  auto payload = store_.payload_by_tag(tag);
  if (!payload) {
    store_.add_event("agent:?", "hello_reject", "unknown tag " + tag + " ip=" + ip);
    return {};
  }
  const auto key = hex_decode(payload->psk);
  if (key.size() != 32) return {};

  std::string err;
  auto frame = frame_open(key, blob, &err);
  if (!frame || frame->type != FrameType::Hello) {
    store_.add_event("agent:?", "hello_reject", err + " tag=" + tag);
    return {};
  }

  nlohmann::json info;
  try {
    info = nlohmann::json::parse(frame->payload);
  } catch (...) {
    return {};
  }
  if (!info.is_object()) return {};

  const std::string hostname = info.value("hostname", "");
  std::string sid;
  // An agent restarted with --resume names the session it must revive; reuse
  // it when the payload tag still matches so reconnect keeps the same record.
  if (auto it = info.find("resume_sid"); it != info.end() && it->is_string()) {
    const std::string want = it->get<std::string>();
    if (auto existing = store_.get_session(want); existing && existing->payload_tag == tag) {
      sid = want;
    }
  }
  if (sid.empty()) {
    // One session record per payload tag and hostname: running the same
    // payload on the machine again (for example after disconnect killed the
    // agent) brings the existing record back online with a fresh pid.
    if (auto existing = store_.find_latest_session(tag, hostname)) {
      sid = existing->sid;
    } else {
      sid = hex_encode(random_bytes(16));
    }
  }

  auto sess = store_.upsert_session(sid, tag, info, transport, ip, payload->sleep_s,
                                    payload->jitter);
  if (!sess) return {};

  Sid ack_sid{};
  const auto raw = hex_decode(sid);
  if (raw.size() != ack_sid.size()) return {};
  std::memcpy(ack_sid.data(), raw.data(), ack_sid.size());

  const nlohmann::json ack = {{"ok", true},
                              {"sid", sid},
                              {"sleep", sess->sleep_s},
                              {"jitter", sess->jitter},
                              {"server_time", now_ms()}};

  auto out = frame_build(key, FrameType::HelloAck, ack_sid, ack.dump(), &err);
  if (!out) return {};

  store_.add_event("agent:" + sid, "checkin",
                   "host=" + sess->hostname + " user=" + sess->username + " via " +
                       transport + " ip=" + ip);
  return *out;
}

}  // namespace rc
