#pragma once

#include <memory>
#include <string>

#include "config.hpp"

namespace rc {

// Winsock lifetime. main() calls net_init() once before any transport runs.
bool net_init(std::string& err);
void net_cleanup();

class Transport {
 public:
  virtual ~Transport() = default;

  virtual const char* name() const = 0;

  // Prepares the channel for the endpoint. May be a no-op for stateless ones.
  virtual bool connect(const Endpoint& ep, bool tls_verify, std::string& err) = 0;

  // Sends one frame and reads exactly one frame back.
  virtual bool exchange(const std::string& request, std::string& reply,
                        std::string& err) = 0;

  virtual void close() = 0;
};

std::unique_ptr<Transport> make_transport(const std::string& kind);

}  // namespace rc
