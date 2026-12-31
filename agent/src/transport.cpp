#include "transport.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>

#include <cstring>
#include <string>
#include <vector>

#include "crypto.hpp"
#include "frame.hpp"
#include "winutil.hpp"

namespace rc {

namespace {

constexpr size_t kMaxReply = 9u * 1024u * 1024u;

bool send_all(SOCKET s, const std::string& data) {
  size_t sent = 0;
  while (sent < data.size()) {
    const int n = send(s, data.data() + sent, static_cast<int>(data.size() - sent), 0);
    if (n > 0) {
      sent += static_cast<size_t>(n);
      continue;
    }
    return false;
  }
  return true;
}

bool recv_exact(SOCKET s, void* buf, size_t len) {
  auto* p = static_cast<char*>(buf);
  size_t got = 0;
  while (got < len) {
    const int n = recv(s, p + got, static_cast<int>(len - got), 0);
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

bool read_frame(SOCKET s, std::string& out, std::string& err) {
  unsigned char header[kHeaderSize];
  if (!recv_exact(s, header, sizeof(header))) {
    err = "recv header failed";
    return false;
  }
  if (std::memcmp(header, kMagic, sizeof(kMagic)) != 0) {
    err = "bad magic from listener";
    return false;
  }
  const uint32_t len = static_cast<uint32_t>(header[21]) |
                       (static_cast<uint32_t>(header[22]) << 8) |
                       (static_cast<uint32_t>(header[23]) << 16) |
                       (static_cast<uint32_t>(header[24]) << 24);
  if (len > kMaxPlaintext) {
    err = "reply too large";
    return false;
  }
  const size_t rest = kNonceSize + len + kTagSize;
  out.assign(reinterpret_cast<char*>(header), sizeof(header));
  const size_t base = out.size();
  out.resize(base + rest);
  if (!recv_exact(s, out.data() + base, rest)) {
    err = "recv body failed";
    return false;
  }
  return true;
}

// ------------------------------------------------------------------- TCP

class TcpTransport final : public Transport {
 public:
  ~TcpTransport() override { close(); }

  const char* name() const override { return "tcp"; }

  bool connect(const Endpoint& ep, bool tls_verify, std::string& err) override {
    (void)tls_verify;
    close();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const std::string port = std::to_string(ep.port);
    if (getaddrinfo(ep.host.c_str(), port.c_str(), &hints, &res) != 0 || !res) {
      err = "resolve failed for " + ep.host;
      return false;
    }

    SOCKET s = INVALID_SOCKET;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
      SOCKET candidate = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
      if (candidate == INVALID_SOCKET) continue;
      if (::connect(candidate, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) {
        s = candidate;
        break;
      }
      closesocket(candidate);
    }
    freeaddrinfo(res);
    if (s == INVALID_SOCKET) {
      err = "connect failed to " + ep.host + ":" + port;
      return false;
    }

    DWORD timeout = 30000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
    sock_ = s;
    return true;
  }

  bool exchange(const std::string& request, std::string& reply, std::string& err) override {
    if (sock_ == INVALID_SOCKET) {
      err = "not connected";
      return false;
    }
    if (!send_all(sock_, request)) {
      err = "send failed";
      return false;
    }
    if (!read_frame(sock_, reply, err)) return false;
    if (reply.size() > kMaxReply) {
      err = "reply too large";
      return false;
    }
    return true;
  }

  void close() override {
    if (sock_ != INVALID_SOCKET) {
      closesocket(sock_);
      sock_ = INVALID_SOCKET;
    }
  }

 private:
  SOCKET sock_ = INVALID_SOCKET;
};

// ----------------------------------------------------------------- HTTPS

class HttpTransport final : public Transport {
 public:
  ~HttpTransport() override { close(); }

  const char* name() const override { return "https"; }

  bool connect(const Endpoint& ep, bool tls_verify, std::string& err) override {
    close();
    host_ = utf8_to_wide(ep.host);
    port_ = static_cast<INTERNET_PORT>(ep.port);
    path_ = utf8_to_wide(ep.path.empty() ? "/api/v2/beacon" : ep.path);
    insecure_ = !tls_verify;

    session_ = WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                           WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                           WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session_) {
      err = "WinHttpOpen failed";
      return false;
    }
    WinHttpSetTimeouts(session_, 10000, 10000, 20000, 40000);
    conn_ = WinHttpConnect(session_, host_.c_str(), port_, 0);
    if (!conn_) {
      err = "WinHttpConnect failed";
      close();
      return false;
    }
    return true;
  }

  bool exchange(const std::string& request, std::string& reply, std::string& err) override {
    if (!conn_) {
      err = "not connected";
      return false;
    }
    HINTERNET req = WinHttpOpenRequest(conn_, L"POST", path_.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       WINHTTP_FLAG_SECURE);
    if (!req) {
      err = "WinHttpOpenRequest failed";
      return false;
    }

    if (insecure_) {
      DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                    SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                    SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                    SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
      WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
    }

    const wchar_t* headers = L"Content-Type: application/octet-stream\r\n";
    BOOL ok = WinHttpSendRequest(req, headers, static_cast<DWORD>(-1),
                                 const_cast<char*>(request.data()),
                                 static_cast<DWORD>(request.size()),
                                 static_cast<DWORD>(request.size()), 0);
    if (ok) ok = WinHttpReceiveResponse(req, nullptr);

    DWORD status = 0;
    DWORD status_len = sizeof(status);
    if (ok) {
      WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                          WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_len,
                          WINHTTP_NO_HEADER_INDEX);
    }

    std::string body;
    if (ok && status == 200) {
      for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req, &avail) || avail == 0) break;
        std::string chunk(avail, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(req, chunk.data(), avail, &read) || read == 0) break;
        chunk.resize(read);
        body += chunk;
        if (body.size() > kMaxReply) {
          ok = FALSE;
          err = "reply too large";
          break;
        }
      }
    }

    WinHttpCloseHandle(req);

    if (!ok) {
      if (err.empty()) err = "https request failed";
      return false;
    }
    if (status != 200) {
      err = "http status " + std::to_string(status);
      return false;
    }
    reply = std::move(body);
    return true;
  }

  void close() override {
    if (conn_) {
      WinHttpCloseHandle(conn_);
      conn_ = nullptr;
    }
    if (session_) {
      WinHttpCloseHandle(session_);
      session_ = nullptr;
    }
  }

 private:
  HINTERNET session_ = nullptr;
  HINTERNET conn_ = nullptr;
  std::wstring host_;
  std::wstring path_;
  INTERNET_PORT port_ = 0;
  bool insecure_ = true;
};

// ------------------------------------------------------------------- WSS

class WsTransport final : public Transport {
 public:
  ~WsTransport() override { close(); }

  const char* name() const override { return "wss"; }

  bool connect(const Endpoint& ep, bool tls_verify, std::string& err) override {
    close();
    const std::wstring host = utf8_to_wide(ep.host);
    const std::wstring path = utf8_to_wide(ep.path.empty() ? "/ws" : ep.path);

    session_ = WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                           WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                           WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session_) {
      err = "WinHttpOpen failed";
      return false;
    }
    WinHttpSetTimeouts(session_, 10000, 10000, 20000, 40000);

    conn_ = WinHttpConnect(session_, host.c_str(), static_cast<INTERNET_PORT>(ep.port), 0);
    if (!conn_) {
      err = "WinHttpConnect failed";
      close();
      return false;
    }

    HINTERNET req = WinHttpOpenRequest(conn_, L"GET", path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       WINHTTP_FLAG_SECURE);
    if (!req) {
      err = "WinHttpOpenRequest failed";
      close();
      return false;
    }

    if (!tls_verify) {
      DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                    SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                    SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                    SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
      WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
    }
    WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0);

    bool ok = WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) &&
              WinHttpReceiveResponse(req, nullptr);
    if (!ok) {
      WinHttpCloseHandle(req);
      err = "websocket upgrade failed";
      close();
      return false;
    }

    ws_ = WinHttpWebSocketCompleteUpgrade(req, 0);
    WinHttpCloseHandle(req);
    if (!ws_) {
      err = "WinHttpWebSocketCompleteUpgrade failed";
      close();
      return false;
    }
    return true;
  }

  bool exchange(const std::string& request, std::string& reply, std::string& err) override {
    if (!ws_) {
      err = "not connected";
      return false;
    }
    // The core answers on a text frame, and a WebSocket text frame has to be
    // valid UTF-8 while the encrypted frame is arbitrary bytes. Base64 keeps
    // both directions text so WinHTTP never rejects the payload (error 12152).
    const std::string encoded = b64_encode(request);
    DWORD rc = WinHttpWebSocketSend(ws_, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                                    const_cast<char*>(encoded.data()),
                                    static_cast<DWORD>(encoded.size()));
    if (rc != ERROR_SUCCESS) {
      err = "ws send " + std::to_string(rc);
      return false;
    }

    std::string out;
    std::vector<char> buf(16384);
    for (;;) {
      DWORD got = 0;
      WINHTTP_WEB_SOCKET_BUFFER_TYPE type = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
      rc = WinHttpWebSocketReceive(ws_, buf.data(), static_cast<DWORD>(buf.size()), &got,
                                   &type);
      if (rc != ERROR_SUCCESS) {
        err = "ws recv " + std::to_string(rc);
        return false;
      }
      if (type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
        err = "ws closed by peer";
        return false;
      }
      out.append(buf.data(), got);
      if (out.size() > kMaxReply) {
        err = "reply too large";
        return false;
      }
      if (type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE ||
          type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE) {
        break;
      }
      if (type != WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE &&
          type != WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE) {
        err = "unexpected ws frame type";
        return false;
      }
    }
    const auto decoded = b64_decode(out);
    if (decoded.empty()) {
      err = "ws reply is not base64";
      return false;
    }
    reply.assign(decoded.begin(), decoded.end());
    return true;
  }

  void close() override {
    if (ws_) {
      WinHttpWebSocketShutdown(ws_, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
      WinHttpCloseHandle(ws_);
      ws_ = nullptr;
    }
    if (conn_) {
      WinHttpCloseHandle(conn_);
      conn_ = nullptr;
    }
    if (session_) {
      WinHttpCloseHandle(session_);
      session_ = nullptr;
    }
  }

 private:
  HINTERNET session_ = nullptr;
  HINTERNET conn_ = nullptr;
  HINTERNET ws_ = nullptr;
};

}  // namespace

bool net_init(std::string& err) {
  WSADATA data{};
  if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
    err = "WSAStartup failed";
    return false;
  }
  return true;
}

void net_cleanup() { WSACleanup(); }

std::unique_ptr<Transport> make_transport(const std::string& kind) {
  if (kind == "tcp") return std::make_unique<TcpTransport>();
  if (kind == "wss") return std::make_unique<WsTransport>();
  return std::make_unique<HttpTransport>();
}

}  // namespace rc
