#include "HybridT3PinnedTls.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <system_error>
#include <unistd.h>
#include <vector>

#if defined(T3_HAS_OPENSSL) && T3_HAS_OPENSSL
#define T3_PINNED_TLS_OPENSSL 1
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

namespace margelo::nitro::app::t3pinnedtls {

namespace {

constexpr const char* kHybridPqKemGroups =
    "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768";
constexpr size_t kMaxKeyPinResponseBytes = 64 * 1024;
constexpr size_t kRelayBufferBytes = 16 * 1024;
constexpr size_t kMaxWorkersPerForwarder = 64;
constexpr int kConnectPollSliceMs = 100;

using SteadyClock = std::chrono::steady_clock;

void closeFdSafe(int& fd) {
  if (fd >= 0) {
    ::close(fd);
    fd = -1;
  }
}

#if defined(T3_PINNED_TLS_OPENSSL)

void suppressSigpipe(int fd) {
#if defined(SO_NOSIGPIPE)
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
  (void)fd;
#endif
}

bool setNonBlocking(int fd, bool nonBlocking) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0) return false;
  const int next = nonBlocking ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
  return ::fcntl(fd, F_SETFL, next) == 0;
}

std::string toLowerAscii(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return value;
}

bool isIpLiteral(const std::string& host) {
  struct in_addr v4 {};
  if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) return true;
  struct in6_addr v6 {};
  return ::inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

bool isHybridPqKemGroupName(const std::string& groupName) {
  const std::string lower = toLowerAscii(groupName);
  return lower == "x25519mlkem768" || lower == "secp384r1mlkem1024" ||
         lower == "secp256r1mlkem768";
}

std::string base64Encode(const uint8_t* data, size_t len) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    const uint32_t a = data[i];
    const uint32_t b = (i + 1 < len) ? data[i + 1] : 0;
    const uint32_t c = (i + 2 < len) ? data[i + 2] : 0;
    const uint32_t triple = (a << 16) | (b << 8) | c;
    out.push_back(kTable[(triple >> 18) & 0x3f]);
    out.push_back(kTable[(triple >> 12) & 0x3f]);
    out.push_back((i + 1 < len) ? kTable[(triple >> 6) & 0x3f] : '=');
    out.push_back((i + 2 < len) ? kTable[triple & 0x3f] : '=');
  }
  return out;
}

bool base64Decode(const std::string& input, std::vector<uint8_t>& out) {
  out.clear();
  auto decodeChar = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  uint32_t val = 0;
  int valb = -8;
  for (unsigned char c : input) {
    if (std::isspace(c)) continue;
    if (c == '=') break;
    const int d = decodeChar(c);
    if (d < 0) return false;
    val = (val << 6) | static_cast<uint32_t>(d);
    valb += 6;
    if (valb >= 0) {
      out.push_back(static_cast<uint8_t>((val >> valb) & 0xff));
      valb -= 8;
    }
  }
  return !out.empty();
}

int remainingDeadlineMs(SteadyClock::time_point deadline) {
  const auto now = SteadyClock::now();
  if (now >= deadline) return 0;
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
  return static_cast<int>(std::min<long long>(ms, std::numeric_limits<int>::max()));
}

bool decodeChunkedBody(const std::string& raw, std::string& out) {
  out.clear();
  size_t pos = 0;
  while (pos < raw.size()) {
    const size_t lineEnd = raw.find("\r\n", pos);
    if (lineEnd == std::string::npos) return false;
    std::string sizeToken = raw.substr(pos, lineEnd - pos);
    const size_t semi = sizeToken.find(';');
    if (semi != std::string::npos) sizeToken.resize(semi);
    while (!sizeToken.empty() && std::isspace(static_cast<unsigned char>(sizeToken.front()))) {
      sizeToken.erase(sizeToken.begin());
    }
    while (!sizeToken.empty() && std::isspace(static_cast<unsigned char>(sizeToken.back()))) {
      sizeToken.pop_back();
    }
    if (sizeToken.empty()) return false;
    for (unsigned char c : sizeToken) {
      if (!std::isxdigit(c)) return false;
    }
    size_t chunkLen = 0;
    try {
      size_t parsedChars = 0;
      const unsigned long long parsed = std::stoull(sizeToken, &parsedChars, 16);
      if (parsedChars != sizeToken.size() || parsed > raw.size()) return false;
      chunkLen = static_cast<size_t>(parsed);
    } catch (...) {
      return false;
    }
    pos = lineEnd + 2;
    if (chunkLen == 0) return true;
    if (pos > raw.size() || chunkLen > raw.size() - pos || raw.size() - pos - chunkLen < 2) {
      return false;
    }
    if (raw[pos + chunkLen] != '\r' || raw[pos + chunkLen + 1] != '\n') {
      return false;
    }
    out.append(raw, pos, chunkLen);
    pos += chunkLen + 2;
  }
  return false;
}

std::string lastOpensslError() {
  const unsigned long err = ::ERR_get_error();
  if (err == 0) return "TLS error";
  char buf[256] = {};
  ::ERR_error_string_n(err, buf, sizeof(buf));
  return std::string(buf);
}

bool extractPeerCertDer(SSL* ssl, std::vector<uint8_t>& derOut) {
  X509* cert = ::SSL_get1_peer_certificate(ssl);
  if (cert == nullptr) return false;
  unsigned char* buf = nullptr;
  const int len = ::i2d_X509(cert, &buf);
  ::X509_free(cert);
  if (len <= 0 || buf == nullptr) {
    ::OPENSSL_free(buf);
    return false;
  }
  derOut.assign(buf, buf + len);
  ::OPENSSL_free(buf);
  return true;
}

std::string getNegotiatedKemGroupName(SSL* ssl) {
  const int nid = static_cast<int>(::SSL_get_negotiated_group(ssl));
  if (nid == NID_undef) return "";
  const char* name = ::SSL_group_to_name(ssl, nid);
  return name != nullptr ? std::string(name) : "";
}

bool configureTls13PqContext(SSL_CTX* ctx, bool allowSessionCache, std::string& errOut) {
  ::ERR_clear_error();
  if (::SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
      ::SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    errOut = "Could not restrict TLS context to TLS 1.3: " + lastOpensslError();
    return false;
  }
  ::SSL_CTX_set_max_early_data(ctx, 0);
#ifdef SSL_OP_ALLOW_NO_DHE_KEX
  // Resume with `psk_dhe_ke` only, whatever a system OpenSSL config says.
  ::SSL_CTX_clear_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX);
#endif
  ::SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  // Self-signed server certs are authenticated by exact DER pin matching (plus key-pin MAC).
  ::SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
  // Require hybrid PQ KEM exclusively; never fall back to classical-only groups.
  if (::SSL_CTX_set1_groups_list(ctx, kHybridPqKemGroups) != 1) {
    errOut = "OpenSSL runtime lacks required hybrid PQ KEM groups: " + lastOpensslError();
    return false;
  }
  if (!allowSessionCache) {
    ::SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    ::SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
  }
  return true;
}

// Offers only the pinned leaf's signature scheme, as `pinnedTlsClient.ts` does, so a dual-cert
// server presents the certificate we pinned and a broken P-256 key cannot answer for ML-DSA-65.
bool restrictToPinnedSigalg(
    SSL_CTX* ctx, const std::vector<uint8_t>& pinnedDer, std::string& errOut) {
  const unsigned char* cursor = pinnedDer.data();
  X509* cert = ::d2i_X509(nullptr, &cursor, static_cast<long>(pinnedDer.size()));
  const char* sigalg = nullptr;
  if (cert != nullptr) {
    EVP_PKEY* key = ::X509_get0_pubkey(cert);
    char group[64] = {};
    if (key != nullptr && ::EVP_PKEY_is_a(key, "ML-DSA-65") == 1) {
      sigalg = "mldsa65";
    } else if (
        key != nullptr && ::EVP_PKEY_is_a(key, "EC") == 1 &&
        ::EVP_PKEY_get_group_name(key, group, sizeof(group), nullptr) == 1 &&
        ::OBJ_txt2nid(group) == NID_X9_62_prime256v1) {
      sigalg = "ecdsa_secp256r1_sha256";
    }
    ::X509_free(cert);
  }
  if (sigalg == nullptr) {
    errOut = "Pinned certificate has an unsupported key algorithm.";
    return false;
  }
  if (::SSL_CTX_set1_sigalgs_list(ctx, sigalg) != 1) {
    errOut = "OpenSSL runtime lacks the pinned signature algorithm: " + lastOpensslError();
    return false;
  }
  return true;
}

int sslValidatedExIndex() {
  static const int idx = ::SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  return idx;
}

int sslCtxForwarderExIndex() {
  static const int idx = ::SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  return idx;
}

#endif // defined(T3_PINNED_TLS_OPENSSL)

} // namespace

struct ForwarderInstance {
  std::string forwardId;
  std::string remoteHost;
  int remotePort = 0;
  int timeoutMs = 10000;
  std::vector<uint8_t> pinnedDer;

  int listenFd = -1;
  int wakePipe[2] = {-1, -1};
  int localPort = 0;
  std::atomic<bool> running{false};
  std::atomic<bool> certRejected{false};

#if defined(T3_PINNED_TLS_OPENSSL)
  SSL_CTX* sslCtx = nullptr;
  std::mutex sessionMutex;
  SSL_SESSION* cachedSession = nullptr;
#endif

  struct WorkerEntry {
    std::atomic<bool> done{false};
    std::thread thread;
  };

  std::mutex activeFdsMutex;
  std::vector<int> activeFds;
  std::mutex joinMutex;
  std::thread acceptThread;
  std::mutex workersMutex;
  std::vector<std::unique_ptr<WorkerEntry>> workers;

  void registerFd(int fd) {
    std::lock_guard lock(activeFdsMutex);
    activeFds.push_back(fd);
    if (!running.load()) {
      ::shutdown(fd, SHUT_RDWR);
    }
  }

  void unregisterFd(int fd) {
    std::lock_guard lock(activeFdsMutex);
    activeFds.erase(std::remove(activeFds.begin(), activeFds.end(), fd), activeFds.end());
  }

  // Non-blocking stop signal safe to invoke on the JS thread.
  void signalStop() {
    running.store(false);
    std::lock_guard lock(activeFdsMutex);
    if (wakePipe[1] >= 0) {
      const char byte = 1;
      (void)::write(wakePipe[1], &byte, 1);
    }
    if (listenFd >= 0) {
      ::shutdown(listenFd, SHUT_RDWR);
    }
    for (int fd : activeFds) {
      ::shutdown(fd, SHUT_RDWR);
    }
  }

  // Idempotent full teardown. Always joins threads and releases resources even if `running`
  // already transitioned to false (e.g. listener POLLERR on suspend or partial init failure).
  void joinAndDestroy() {
    signalStop();
    std::lock_guard joinLock(joinMutex);

    if (acceptThread.joinable()) {
      if (acceptThread.get_id() != std::this_thread::get_id()) {
        acceptThread.join();
      } else {
        acceptThread.detach();
      }
    }

    std::vector<std::unique_ptr<WorkerEntry>> toJoin;
    {
      std::lock_guard lock(workersMutex);
      toJoin.swap(workers);
    }
    for (auto& w : toJoin) {
      if (w->thread.joinable()) {
        if (w->thread.get_id() != std::this_thread::get_id()) {
          w->thread.join();
        } else {
          w->thread.detach();
        }
      }
    }

    {
      std::lock_guard lock(activeFdsMutex);
      closeFdSafe(listenFd);
      closeFdSafe(wakePipe[0]);
      closeFdSafe(wakePipe[1]);
    }

#if defined(T3_PINNED_TLS_OPENSSL)
    {
      std::lock_guard lock(sessionMutex);
      if (cachedSession != nullptr) {
        ::SSL_SESSION_free(cachedSession);
        cachedSession = nullptr;
      }
    }
    if (sslCtx != nullptr) {
      ::SSL_CTX_set_ex_data(sslCtx, sslCtxForwarderExIndex(), nullptr);
      ::SSL_CTX_free(sslCtx);
      sslCtx = nullptr;
    }
#endif
  }

  ~ForwarderInstance() { joinAndDestroy(); }
};

void ForwarderRegistryState::dispatchReap(std::shared_ptr<ForwarderInstance> fwd) {
  if (fwd == nullptr) return;
  fwd->signalStop();

  bool spawned = false;
  {
    std::lock_guard lock(reaperMutex);
    reapers.erase(
        std::remove_if(
            reapers.begin(),
            reapers.end(),
            [](std::unique_ptr<ReaperEntry>& entry) {
              if (!entry->done.load()) return false;
              if (entry->thread.joinable()) entry->thread.join();
              return true;
            }),
        reapers.end());

    if (!reapersClosed) {
      auto entry = std::make_unique<ReaperEntry>();
      auto* rawEntry = entry.get();
      try {
        entry->thread = std::thread([fwd, rawEntry]() {
          fwd->joinAndDestroy();
          rawEntry->done.store(true);
        });
        reapers.push_back(std::move(entry));
        spawned = true;
      } catch (const std::system_error&) {
        spawned = false;
      }
    }
  }
  if (!spawned) {
    // Fallback to inline teardown outside lock rather than leaking or terminating.
    fwd->joinAndDestroy();
  }
}

void ForwarderRegistryState::joinAllReapers() {
  while (true) {
    std::vector<std::unique_ptr<ReaperEntry>> toJoin;
    {
      std::lock_guard lock(reaperMutex);
      reapersClosed = true;
      toJoin.swap(reapers);
    }
    if (toJoin.empty()) break;
    for (auto& entry : toJoin) {
      if (entry->thread.joinable()) {
        entry->thread.join();
      }
    }
  }
}

namespace {

#if defined(T3_PINNED_TLS_OPENSSL)

int connectTcpWithDeadline(
    const std::string& host,
    int port,
    SteadyClock::time_point deadline,
    ForwarderInstance* fwd,
    std::string& errOut) {
  struct addrinfo hints {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;

  const std::string portStr = std::to_string(port);
  struct addrinfo* res = nullptr;
  const int gai = ::getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res);
  if (gai != 0 || res == nullptr) {
    errOut = std::string("Could not resolve ") + host + ": " + ::gai_strerror(gai);
    return -1;
  }

  int connectedFd = -1;
  std::string lastErr = "Connection failed";
  for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
    if (fwd != nullptr && !fwd->running.load()) {
      lastErr = "Forwarder stopped";
      break;
    }
    if (remainingDeadlineMs(deadline) <= 0) {
      lastErr = "Connection timed out";
      break;
    }

    int fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (fd < 0) {
      lastErr = std::strerror(errno);
      continue;
    }
    suppressSigpipe(fd);
    int nodelay = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    setNonBlocking(fd, true);
    if (fwd != nullptr) {
      fwd->registerFd(fd);
    }

    const int rc = ::connect(fd, rp->ai_addr, rp->ai_addrlen);
    if (rc == 0) {
      setNonBlocking(fd, false);
      connectedFd = fd;
      break;
    }
    if (errno == EINPROGRESS) {
      while (true) {
        if (fwd != nullptr && !fwd->running.load()) {
          lastErr = "Forwarder stopped";
          break;
        }
        const int leftMs = remainingDeadlineMs(deadline);
        if (leftMs <= 0) {
          lastErr = "Connection timed out";
          break;
        }
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int sliceMs = std::min(leftMs, kConnectPollSliceMs);
        const int prc = ::poll(&pfd, 1, sliceMs);
        if (prc > 0) {
          int soErr = 0;
          socklen_t len = sizeof(soErr);
          if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 && soErr == 0) {
            setNonBlocking(fd, false);
            connectedFd = fd;
          } else {
            lastErr = soErr != 0 ? std::strerror(soErr) : "Socket connect error";
          }
          break;
        }
        if (prc < 0 && errno != EINTR) {
          lastErr = std::strerror(errno);
          break;
        }
      }
      if (connectedFd >= 0) break;
    } else {
      lastErr = std::strerror(errno);
    }

    if (fwd != nullptr) {
      fwd->unregisterFd(fd);
    }
    ::close(fd);
  }
  ::freeaddrinfo(res);

  if (connectedFd < 0) {
    errOut = lastErr;
    return -1;
  }

  const int ioTimeoutMs = std::max(500, remainingDeadlineMs(deadline));
  struct timeval tv {};
  tv.tv_sec = ioTimeoutMs / 1000;
  tv.tv_usec = (ioTimeoutMs % 1000) * 1000;
  ::setsockopt(connectedFd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(connectedFd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  return connectedFd;
}

// OpenSSL TLS 1.3 delivers NewSessionTicket post-handshake; cache only for pin-validated SSLs.
int onNewTls13Session(SSL* ssl, SSL_SESSION* sess) {
  if (ssl == nullptr || sess == nullptr) return 0;
  if (::SSL_get_ex_data(ssl, sslValidatedExIndex()) == nullptr) return 0;
  SSL_CTX* ctx = ::SSL_get_SSL_CTX(ssl);
  if (ctx == nullptr) return 0;
  auto* fwd = static_cast<ForwarderInstance*>(::SSL_CTX_get_ex_data(ctx, sslCtxForwarderExIndex()));
  if (fwd == nullptr || !fwd->running.load()) return 0;
  std::lock_guard lock(fwd->sessionMutex);
  if (fwd->cachedSession != nullptr) {
    ::SSL_SESSION_free(fwd->cachedSession);
  }
  fwd->cachedSession = sess;
  return 1; // Ownership of `sess` transferred to `fwd->cachedSession`.
}

void relaySingleConnection(std::shared_ptr<ForwarderInstance> fwd, int localFd) {
  suppressSigpipe(localFd);
  fwd->registerFd(localFd);

  int remoteFd = -1;
  SSL* ssl = nullptr;
  auto cleanup = [&]() {
    if (ssl != nullptr) {
      ::SSL_set_ex_data(ssl, sslValidatedExIndex(), nullptr);
      ::SSL_shutdown(ssl);
      ::SSL_free(ssl);
      ssl = nullptr;
    }
    if (remoteFd >= 0) {
      fwd->unregisterFd(remoteFd);
      closeFdSafe(remoteFd);
    }
    fwd->unregisterFd(localFd);
    closeFdSafe(localFd);
  };

  if (!fwd->running.load()) {
    cleanup();
    return;
  }

  // Do NOT read any bytes from localFd until upstream pinned PQ TLS 1.3 validates.
  const auto deadline = SteadyClock::now() + std::chrono::milliseconds(fwd->timeoutMs);
  std::string err;
  remoteFd = connectTcpWithDeadline(fwd->remoteHost, fwd->remotePort, deadline, fwd.get(), err);
  if (remoteFd < 0 || !fwd->running.load()) {
    cleanup();
    return;
  }

  ssl = ::SSL_new(fwd->sslCtx);
  if (ssl == nullptr) {
    cleanup();
    return;
  }
  if (!isIpLiteral(fwd->remoteHost)) {
    ::SSL_set_tlsext_host_name(ssl, fwd->remoteHost.c_str());
  }
  ::SSL_set_fd(ssl, remoteFd);

  // Attach this pin's isolated session ticket if one was cached after prior full validation.
  {
    std::lock_guard lock(fwd->sessionMutex);
    if (fwd->cachedSession != nullptr) {
      ::SSL_set_session(ssl, fwd->cachedSession);
    }
  }

  ::ERR_clear_error();
  if (::SSL_connect(ssl) != 1) {
    // A server without the pinned algorithm refuses our one signature scheme instead of presenting
    // another certificate; report both the same way so `ensureForward` re-authenticates or blocks.
    if (ERR_GET_REASON(::ERR_peek_error()) == SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE) {
      fwd->certRejected.store(true);
    }
    cleanup();
    return;
  }

  // Verify TLS 1.3 + mandatory hybrid PQ KEM on EVERY full and resumed handshake.
  if (::SSL_version(ssl) != TLS1_3_VERSION) {
    cleanup();
    return;
  }
  const std::string kemGroup = getNegotiatedKemGroupName(ssl);
  if (!isHybridPqKemGroupName(kemGroup)) {
    cleanup();
    return;
  }

  const bool reused = (::SSL_session_reused(ssl) == 1);
  if (!reused) {
    std::vector<uint8_t> peerDer;
    if (!extractPeerCertDer(ssl, peerDer) ||
        peerDer.size() != fwd->pinnedDer.size() ||
        ::CRYPTO_memcmp(peerDer.data(), fwd->pinnedDer.data(), peerDer.size()) != 0) {
      {
        std::lock_guard lock(fwd->sessionMutex);
        if (fwd->cachedSession != nullptr) {
          ::SSL_SESSION_free(fwd->cachedSession);
          fwd->cachedSession = nullptr;
        }
      }
      fwd->certRejected.store(true);
      cleanup();
      return;
    }
  }
  // Mark SSL validated so post-handshake TLS 1.3 NewSessionTicket callbacks may cache it.
  ::SSL_set_ex_data(ssl, sslValidatedExIndex(), fwd.get());

  // Switch both sockets to non-blocking for bidirectional HTTP/1.1 + WebSocket byte relay.
  // Clear SO_RCVTIMEO/SO_SNDTIMEO so long-lived WebSocket streams do not time out on idle.
  struct timeval zeroTv {};
  ::setsockopt(remoteFd, SOL_SOCKET, SO_RCVTIMEO, &zeroTv, sizeof(zeroTv));
  ::setsockopt(remoteFd, SOL_SOCKET, SO_SNDTIMEO, &zeroTv, sizeof(zeroTv));
  setNonBlocking(localFd, true);
  setNonBlocking(remoteFd, true);

  std::vector<uint8_t> toRemote;
  std::vector<uint8_t> toLocal;
  uint8_t scratch[kRelayBufferBytes];
  bool localEof = false;
  bool remoteEof = false;
  bool remoteHalfClosed = false;
  bool localHalfClosed = false;

  // OpenSSL SSL_write / SSL_shutdown retry state: never issue another SSL_read/SSL_shutdown
  // while a previous non-blocking SSL_write or SSL_shutdown awaits WANT_READ/WANT_WRITE.
  size_t pendingSslWriteLen = 0;
  bool sslWriteWantsRead = false;
  bool sslWriteWantsWrite = false;
  bool sslShutdownPending = false;
  bool sslShutdownWantsRead = false;
  bool sslShutdownWantsWrite = false;
  bool sslReadWantsRead = false;
  bool sslReadWantsWrite = false;

  auto attemptSslShutdown = [&]() {
    ::ERR_clear_error();
    const int rc = ::SSL_shutdown(ssl);
    if (rc >= 0) {
      remoteHalfClosed = true;
      sslShutdownPending = false;
      sslShutdownWantsRead = false;
      sslShutdownWantsWrite = false;
      return;
    }
    const int sslErr = ::SSL_get_error(ssl, rc);
    if (sslErr == SSL_ERROR_WANT_READ) {
      sslShutdownPending = true;
      sslShutdownWantsRead = true;
      sslShutdownWantsWrite = false;
    } else if (sslErr == SSL_ERROR_WANT_WRITE) {
      sslShutdownPending = true;
      sslShutdownWantsWrite = true;
      sslShutdownWantsRead = false;
    } else {
      remoteHalfClosed = true;
      sslShutdownPending = false;
      sslShutdownWantsRead = false;
      sslShutdownWantsWrite = false;
    }
  };

  while (fwd->running.load()) {
    if (localEof && toRemote.empty() && pendingSslWriteLen == 0 && !remoteHalfClosed &&
        !sslShutdownPending) {
      attemptSslShutdown();
    }
    if (remoteEof && toLocal.empty() && !localHalfClosed) {
      localHalfClosed = true;
      ::shutdown(localFd, SHUT_WR);
    }
    if (localEof && remoteEof && toRemote.empty() && toLocal.empty() && !sslShutdownPending) {
      break;
    }

    // Drain bytes already buffered inside OpenSSL only when no SSL_write/SSL_shutdown retry is pending.
    if (!remoteEof && pendingSslWriteLen == 0 && !sslShutdownPending && ::SSL_pending(ssl) > 0 &&
        toLocal.size() < kRelayBufferBytes * 2) {
      ::ERR_clear_error();
      const int n = ::SSL_read(ssl, scratch, sizeof(scratch));
      if (n > 0) {
        toLocal.insert(toLocal.end(), scratch, scratch + n);
        sslReadWantsRead = false;
        sslReadWantsWrite = false;
        continue;
      }
      const int sslErr = ::SSL_get_error(ssl, n);
      if (sslErr == SSL_ERROR_ZERO_RETURN) {
        remoteEof = true;
        sslReadWantsRead = false;
        sslReadWantsWrite = false;
        continue;
      }
      if (sslErr == SSL_ERROR_WANT_READ) {
        sslReadWantsRead = true;
        sslReadWantsWrite = false;
      } else if (sslErr == SSL_ERROR_WANT_WRITE) {
        sslReadWantsWrite = true;
        sslReadWantsRead = false;
      } else {
        break;
      }
    }

    struct pollfd pfds[2] = {};
    pfds[0].fd = localFd;
    pfds[0].events = static_cast<short>(
        (!localEof && toRemote.size() < kRelayBufferBytes * 2 ? POLLIN : 0) |
        (!toLocal.empty() ? POLLOUT : 0));

    bool wantRemoteRead = false;
    bool wantRemoteWrite = false;
    if (pendingSslWriteLen > 0) {
      wantRemoteRead = sslWriteWantsRead;
      wantRemoteWrite = sslWriteWantsWrite || !sslWriteWantsRead;
    } else if (sslShutdownPending) {
      wantRemoteRead = sslShutdownWantsRead;
      wantRemoteWrite = sslShutdownWantsWrite || !sslShutdownWantsRead;
    } else {
      wantRemoteRead =
          (!remoteEof && toLocal.size() < kRelayBufferBytes * 2 && !sslReadWantsWrite) ||
          sslReadWantsRead;
      wantRemoteWrite = !toRemote.empty() || sslReadWantsWrite;
    }
    pfds[1].fd = remoteFd;
    pfds[1].events = static_cast<short>((wantRemoteRead ? POLLIN : 0) |
                                        (wantRemoteWrite ? POLLOUT : 0));

    const int prc = ::poll(pfds, 2, 250);
    if (prc < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (prc == 0) continue;

    if ((pfds[0].revents & (POLLERR | POLLNVAL)) != 0 ||
        (pfds[1].revents & (POLLERR | POLLNVAL)) != 0) {
      break;
    }

    // 1. Read from local loopback client -> queue for remote TLS.
    if ((pfds[0].revents & (POLLIN | POLLHUP)) != 0 && !localEof &&
        toRemote.size() < kRelayBufferBytes * 2) {
      const ssize_t n = ::recv(localFd, scratch, sizeof(scratch), 0);
      if (n > 0) {
        toRemote.insert(toRemote.end(), scratch, scratch + n);
      } else if (n == 0) {
        localEof = true;
      } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
        break;
      }
    }

    // 2. Write queued bytes to remote TLS (preserving exact slice length on WANT_* retry).
    const bool canRetryWrite =
        !toRemote.empty() && !sslShutdownPending &&
        ((pendingSslWriteLen == 0 && !sslWriteWantsRead && !sslWriteWantsWrite) ||
         (sslWriteWantsRead && (pfds[1].revents & (POLLIN | POLLHUP)) != 0) ||
         (sslWriteWantsWrite && (pfds[1].revents & (POLLOUT | POLLHUP)) != 0));
    if (canRetryWrite) {
      const size_t writeLen =
          pendingSslWriteLen > 0
              ? std::min(pendingSslWriteLen, toRemote.size())
              : std::min(toRemote.size(), kRelayBufferBytes);
      ::ERR_clear_error();
      const int n = ::SSL_write(ssl, toRemote.data(), static_cast<int>(writeLen));
      if (n > 0) {
        toRemote.erase(toRemote.begin(), toRemote.begin() + n);
        pendingSslWriteLen = 0;
        sslWriteWantsRead = false;
        sslWriteWantsWrite = false;
      } else {
        const int sslErr = ::SSL_get_error(ssl, n);
        if (sslErr == SSL_ERROR_WANT_READ) {
          pendingSslWriteLen = writeLen;
          sslWriteWantsRead = true;
          sslWriteWantsWrite = false;
        } else if (sslErr == SSL_ERROR_WANT_WRITE) {
          pendingSslWriteLen = writeLen;
          sslWriteWantsWrite = true;
          sslWriteWantsRead = false;
        } else {
          break;
        }
      }
    }

    // 2b. Retry pending half-close SSL_shutdown once the requested socket direction is ready.
    if (sslShutdownPending && pendingSslWriteLen == 0 &&
        ((sslShutdownWantsRead && (pfds[1].revents & (POLLIN | POLLHUP)) != 0) ||
         (sslShutdownWantsWrite && (pfds[1].revents & (POLLOUT | POLLHUP)) != 0))) {
      attemptSslShutdown();
    }

    // 3. Read from remote TLS -> queue for local loopback client (only when no write/shutdown retry is pending).
    const bool canReadRemote =
        !remoteEof && pendingSslWriteLen == 0 && !sslShutdownPending &&
        toLocal.size() < kRelayBufferBytes * 2 &&
        ((!sslReadWantsWrite && (pfds[1].revents & (POLLIN | POLLHUP)) != 0) ||
         (sslReadWantsWrite && (pfds[1].revents & (POLLOUT | POLLHUP)) != 0));
    if (canReadRemote) {
      ::ERR_clear_error();
      const int n = ::SSL_read(ssl, scratch, sizeof(scratch));
      if (n > 0) {
        toLocal.insert(toLocal.end(), scratch, scratch + n);
        sslReadWantsRead = false;
        sslReadWantsWrite = false;
      } else {
        const int sslErr = ::SSL_get_error(ssl, n);
        if (sslErr == SSL_ERROR_ZERO_RETURN) {
          remoteEof = true;
          sslReadWantsRead = false;
          sslReadWantsWrite = false;
        } else if (sslErr == SSL_ERROR_WANT_READ) {
          sslReadWantsRead = true;
          sslReadWantsWrite = false;
        } else if (sslErr == SSL_ERROR_WANT_WRITE) {
          sslReadWantsWrite = true;
          sslReadWantsRead = false;
        } else {
          break;
        }
      }
    }

    // 4. Write queued bytes to local loopback client.
    if (!toLocal.empty() && (pfds[0].revents & (POLLOUT | POLLHUP)) != 0) {
      const ssize_t n = ::send(localFd, toLocal.data(), toLocal.size(), 0);
      if (n > 0) {
        toLocal.erase(toLocal.begin(), toLocal.begin() + n);
      } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
        break;
      }
    }
  }

  cleanup();
}

#endif // defined(T3_PINNED_TLS_OPENSSL)

} // namespace

HybridT3PinnedTls::~HybridT3PinnedTls() {
  std::vector<std::shared_ptr<ForwarderInstance>> all;
  {
    std::lock_guard lock(state_->mutex);
    state_->destroyed = true;
    all.reserve(state_->forwarders.size());
    for (auto& [_, fwd] : state_->forwarders) {
      all.push_back(std::move(fwd));
    }
    state_->forwarders.clear();
  }
  for (auto& fwd : all) {
    fwd->joinAndDestroy();
  }
  state_->joinAllReapers();
}

PinnedTlsCapabilities HybridT3PinnedTls::getCapabilities() {
#if defined(T3_PINNED_TLS_OPENSSL)
  std::vector<std::string> algs;
  if (EVP_PKEY_CTX* mldsa = ::EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr);
      mldsa != nullptr) {
    ::EVP_PKEY_CTX_free(mldsa);
    algs.emplace_back("ml-dsa-65");
  }
  algs.emplace_back("p256");

  // Confirm OpenSSL supports the mandatory hybrid PQ KEM group list.
  bool pqAvailable = false;
  if (SSL_CTX* probeCtx = ::SSL_CTX_new(::TLS_client_method()); probeCtx != nullptr) {
    std::string ignored;
    pqAvailable = configureTls13PqContext(probeCtx, false, ignored);
    ::SSL_CTX_free(probeCtx);
  }
  return PinnedTlsCapabilities(
      pqAvailable,
      pqAvailable ? std::move(algs) : std::vector<std::string>{},
      ::OpenSSL_version(OPENSSL_VERSION));
#else
  return PinnedTlsCapabilities(false, {}, "");
#endif
}

Promise<KeyPinProbeResponse> HybridT3PinnedTls::probeKeyPin(
    const std::string& host,
    double port,
    const std::string& requestJson,
    const std::string& expectedCertDerBase64,
    double timeoutMs) {
  return Promise<KeyPinProbeResponse>::async([host, port, requestJson, expectedCertDerBase64,
                                              timeoutMs]() -> KeyPinProbeResponse {
#if !defined(T3_PINNED_TLS_OPENSSL)
    (void)host;
    (void)port;
    (void)requestJson;
    (void)expectedCertDerBase64;
    (void)timeoutMs;
    return KeyPinProbeResponse(
        0, "", "", "", "connect_failed", "Bundled OpenSSL 3.5+ is not linked in this build.");
#else
    const int portInt = static_cast<int>(port);
    const int timeoutInt = std::max(500, static_cast<int>(timeoutMs));
    if (portInt < 1 || portInt > 65535) {
      return KeyPinProbeResponse(0, "", "", "", "connect_failed", "Invalid target port.");
    }

    std::vector<uint8_t> expectedDer;
    if (!expectedCertDerBase64.empty() && !base64Decode(expectedCertDerBase64, expectedDer)) {
      return KeyPinProbeResponse(
          0, "", "", "", "certificate_rejected", "Invalid expected certificate DER.");
    }

    SSL_CTX* ctx = ::SSL_CTX_new(::TLS_client_method());
    if (ctx == nullptr) {
      return KeyPinProbeResponse(0, "", "", "", "connect_failed", "Could not create SSL_CTX.");
    }
    std::string ctxErr;
    if (!configureTls13PqContext(ctx, false, ctxErr)) {
      ::SSL_CTX_free(ctx);
      return KeyPinProbeResponse(0, "", "", "", "pq_kem_required", ctxErr);
    }
    if (!expectedDer.empty() && !restrictToPinnedSigalg(ctx, expectedDer, ctxErr)) {
      ::SSL_CTX_free(ctx);
      return KeyPinProbeResponse(0, "", "", "", "certificate_rejected", ctxErr);
    }

    const auto deadline = SteadyClock::now() + std::chrono::milliseconds(timeoutInt);
    std::string tcpErr;
    int fd = connectTcpWithDeadline(host, portInt, deadline, nullptr, tcpErr);
    if (fd < 0) {
      ::SSL_CTX_free(ctx);
      return KeyPinProbeResponse(0, "", "", "", "connect_failed", tcpErr);
    }

    SSL* ssl = ::SSL_new(ctx);
    if (ssl == nullptr) {
      closeFdSafe(fd);
      ::SSL_CTX_free(ctx);
      return KeyPinProbeResponse(0, "", "", "", "connect_failed", "Could not create SSL handle.");
    }
    if (!isIpLiteral(host)) {
      ::SSL_set_tlsext_host_name(ssl, host.c_str());
    }
    ::SSL_set_fd(ssl, fd);

    auto finish = [&](KeyPinProbeResponse result) {
      ::SSL_shutdown(ssl);
      ::SSL_free(ssl);
      closeFdSafe(fd);
      ::SSL_CTX_free(ctx);
      return result;
    };

    ::ERR_clear_error();
    if (::SSL_connect(ssl) != 1) {
      return finish(KeyPinProbeResponse(
          0, "", "", "", "connect_failed", "TLS 1.3 handshake failed: " + lastOpensslError()));
    }

    if (::SSL_version(ssl) != TLS1_3_VERSION) {
      return finish(KeyPinProbeResponse(
          0, "", "", "", "connect_failed", "Server did not negotiate TLS 1.3."));
    }
    if (::SSL_session_reused(ssl) != 0) {
      return finish(KeyPinProbeResponse(
          0, "", "", "", "not_direct_tls", "Key-pin probe unexpectedly resumed a TLS session."));
    }

    const std::string kemGroup = getNegotiatedKemGroupName(ssl);
    if (!isHybridPqKemGroupName(kemGroup)) {
      return finish(KeyPinProbeResponse(
          0, "", "", kemGroup, "pq_kem_required",
          "Server did not negotiate a required hybrid post-quantum KEM."));
    }

    std::vector<uint8_t> peerDer;
    if (!extractPeerCertDer(ssl, peerDer)) {
      return finish(KeyPinProbeResponse(
          0, "", "", kemGroup, "certificate_rejected", "Server presented no leaf certificate."));
    }
    const std::string certDerB64 = base64Encode(peerDer.data(), peerDer.size());
    if (!expectedDer.empty() &&
        (peerDer.size() != expectedDer.size() ||
         ::CRYPTO_memcmp(peerDer.data(), expectedDer.data(), peerDer.size()) != 0)) {
      return finish(KeyPinProbeResponse(
          0, "", certDerB64, kemGroup, "certificate_rejected",
          "Server certificate did not match expected pin."));
    }

    const std::string hostHeader =
        (host.find(':') != std::string::npos ? "[" + host + "]" : host) + ":" +
        std::to_string(portInt);
    const std::string httpReq =
        "POST /api/auth/key-pin HTTP/1.1\r\n"
        "Host: " +
        hostHeader +
        "\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " +
        std::to_string(requestJson.size()) +
        "\r\n"
        "Connection: close\r\n\r\n" +
        requestJson;

    size_t written = 0;
    while (written < httpReq.size()) {
      if (remainingDeadlineMs(deadline) <= 0) {
        return finish(KeyPinProbeResponse(
            0, "", certDerB64, kemGroup, "connect_failed", "Timed out writing key-pin request."));
      }
      ::ERR_clear_error();
      const int n = ::SSL_write(
          ssl, httpReq.data() + written, static_cast<int>(httpReq.size() - written));
      if (n <= 0) {
        return finish(KeyPinProbeResponse(
            0, "", certDerB64, kemGroup, "connect_failed", "Failed writing key-pin request."));
      }
      written += static_cast<size_t>(n);
    }

    std::string rawResp;
    rawResp.reserve(2048);
    char buf[4096];
    while (rawResp.size() < kMaxKeyPinResponseBytes) {
      if (remainingDeadlineMs(deadline) <= 0) {
        return finish(KeyPinProbeResponse(
            0, "", certDerB64, kemGroup, "connect_failed", "Timed out reading key-pin response."));
      }
      ::ERR_clear_error();
      const int n = ::SSL_read(ssl, buf, sizeof(buf));
      if (n > 0) {
        const size_t take =
            std::min(static_cast<size_t>(n), kMaxKeyPinResponseBytes - rawResp.size());
        rawResp.append(buf, take);
      } else {
        break;
      }
    }

    const size_t headerEnd = rawResp.find("\r\n\r\n");
    if (headerEnd == std::string::npos) {
      return finish(KeyPinProbeResponse(
          0, "", certDerB64, kemGroup, "connect_failed", "Incomplete HTTP response from key-pin."));
    }

    const std::string headerBlock = rawResp.substr(0, headerEnd);
    const size_t firstLineEnd = headerBlock.find("\r\n");
    const std::string statusLine =
        headerBlock.substr(0, firstLineEnd == std::string::npos ? headerBlock.size() : firstLineEnd);
    int statusCode = 0;
    {
      const size_t sp1 = statusLine.find(' ');
      if (sp1 != std::string::npos) {
        try {
          statusCode = std::stoi(statusLine.substr(sp1 + 1));
        } catch (...) {
          statusCode = 0;
        }
      }
    }
    if (statusCode <= 0) {
      return finish(KeyPinProbeResponse(
          0, "", certDerB64, kemGroup, "connect_failed", "Invalid HTTP status from key-pin."));
    }

    std::string body = rawResp.substr(headerEnd + 4);
    const std::string lowerHeaders = toLowerAscii(headerBlock);
    if (lowerHeaders.find("transfer-encoding: chunked") != std::string::npos) {
      std::string decoded;
      if (!decodeChunkedBody(body, decoded)) {
        return finish(KeyPinProbeResponse(
            0, "", certDerB64, kemGroup, "connect_failed",
            "Malformed chunked HTTP response from key-pin."));
      }
      body = std::move(decoded);
    }

    return finish(KeyPinProbeResponse(statusCode, body, certDerB64, kemGroup, "", ""));
#endif
  });
}

Promise<StartForwarderResult> HybridT3PinnedTls::startForwarder(
    const std::string& forwardId,
    const std::string& host,
    double port,
    const std::string& certDerBase64,
    double timeoutMs) {
  auto state = state_;
  return Promise<StartForwarderResult>::async(
      [state, forwardId, host, port, certDerBase64, timeoutMs]() -> StartForwarderResult {
#if !defined(T3_PINNED_TLS_OPENSSL)
        (void)state;
        (void)forwardId;
        (void)host;
        (void)port;
        (void)certDerBase64;
        (void)timeoutMs;
        return StartForwarderResult(
            0, "forward_failed", "Bundled OpenSSL 3.5+ is not linked in this build.");
#else
        const int portInt = static_cast<int>(port);
        if (portInt < 1 || portInt > 65535) {
          return StartForwarderResult(0, "invalid_url", "Invalid remote port.");
        }

        auto fwd = std::make_shared<ForwarderInstance>();
        fwd->forwardId = forwardId;
        fwd->remoteHost = host;
        fwd->remotePort = portInt;
        fwd->timeoutMs = std::max(500, static_cast<int>(timeoutMs));
        if (!base64Decode(certDerBase64, fwd->pinnedDer)) {
          return StartForwarderResult(0, "certificate_rejected", "Invalid pinned certificate DER.");
        }

        fwd->sslCtx = ::SSL_CTX_new(::TLS_client_method());
        if (fwd->sslCtx == nullptr) {
          return StartForwarderResult(0, "forward_failed", "Could not allocate SSL_CTX.");
        }
        std::string ctxErr;
        if (!configureTls13PqContext(fwd->sslCtx, true, ctxErr)) {
          return StartForwarderResult(0, "pq_kem_required", ctxErr);
        }
        if (!restrictToPinnedSigalg(fwd->sslCtx, fwd->pinnedDer, ctxErr)) {
          return StartForwarderResult(0, "certificate_rejected", ctxErr);
        }
        ::SSL_CTX_set_session_cache_mode(fwd->sslCtx, SSL_SESS_CACHE_CLIENT);
        ::SSL_CTX_set_ex_data(fwd->sslCtx, sslCtxForwarderExIndex(), fwd.get());
        ::SSL_CTX_sess_set_new_cb(fwd->sslCtx, onNewTls13Session);

        if (::pipe(fwd->wakePipe) != 0) {
          return StartForwarderResult(
              0, "forward_failed", "Could not create forwarder wakeup pipe.");
        }
        setNonBlocking(fwd->wakePipe[0], true);
        setNonBlocking(fwd->wakePipe[1], true);

        int listenFd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listenFd < 0) {
          return StartForwarderResult(0, "forward_failed", "Could not create loopback socket.");
        }
        suppressSigpipe(listenFd);
        int reuse = 1;
        ::setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(0);
        if (::bind(listenFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(listenFd, 64) != 0) {
          const std::string err = std::strerror(errno);
          closeFdSafe(listenFd);
          return StartForwarderResult(
              0, "forward_failed", "Could not bind loopback listener: " + err);
        }

        struct sockaddr_in boundAddr {};
        socklen_t boundLen = sizeof(boundAddr);
        if (::getsockname(
                listenFd, reinterpret_cast<struct sockaddr*>(&boundAddr), &boundLen) != 0) {
          closeFdSafe(listenFd);
          return StartForwarderResult(0, "forward_failed", "Could not query bound loopback port.");
        }

        setNonBlocking(listenFd, true);
        fwd->listenFd = listenFd;
        fwd->localPort = ntohs(boundAddr.sin_port);
        fwd->running.store(true);

        bool wasDestroyed = false;
        {
          std::lock_guard lock(state->mutex);
          wasDestroyed = state->destroyed;
        }
        if (wasDestroyed) {
          fwd->joinAndDestroy();
          return StartForwarderResult(0, "forward_failed", "Pinned TLS module was shut down.");
        }

        // Start acceptThread BEFORE publishing `fwd` so concurrent stopForwarder always sees it.
        try {
          fwd->acceptThread = std::thread([fwd]() {
            while (fwd->running.load()) {
              struct pollfd pfds[2] = {};
              pfds[0].fd = fwd->listenFd;
              pfds[0].events = POLLIN;
              pfds[1].fd = fwd->wakePipe[0];
              pfds[1].events = POLLIN;

              const int prc = ::poll(pfds, 2, 500);
              if (prc < 0) {
                if (errno == EINTR) continue;
                fwd->running.store(false);
                break;
              }
              if (prc == 0) continue;
              if ((pfds[1].revents & POLLIN) != 0) break;
              if ((pfds[0].revents & (POLLERR | POLLNVAL | POLLHUP)) != 0) {
                fwd->running.store(false);
                break;
              }
              if ((pfds[0].revents & POLLIN) == 0) continue;

              struct sockaddr_in peerAddr {};
              socklen_t peerLen = sizeof(peerAddr);
              int clientFd = ::accept(
                  fwd->listenFd, reinterpret_cast<struct sockaddr*>(&peerAddr), &peerLen);
              if (clientFd < 0) {
                const int err = errno;
                if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR ||
                    err == ECONNABORTED || err == EPROTO) {
                  continue;
                }
                if (err == EMFILE || err == ENFILE || err == ENOBUFS || err == ENOMEM) {
                  std::this_thread::sleep_for(std::chrono::milliseconds(50));
                  continue;
                }
                fwd->running.store(false);
                break;
              }
              if (peerAddr.sin_family != AF_INET ||
                  peerAddr.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
                ::close(clientFd);
                continue;
              }

              std::lock_guard lock(fwd->workersMutex);
              fwd->workers.erase(
                  std::remove_if(
                      fwd->workers.begin(),
                      fwd->workers.end(),
                      [](std::unique_ptr<ForwarderInstance::WorkerEntry>& w) {
                        if (!w->done.load()) return false;
                        if (w->thread.joinable()) w->thread.join();
                        return true;
                      }),
                  fwd->workers.end());

              if (fwd->workers.size() >= kMaxWorkersPerForwarder) {
                ::close(clientFd);
                continue;
              }

              auto entry = std::make_unique<ForwarderInstance::WorkerEntry>();
              auto* rawEntry = entry.get();
              try {
                entry->thread = std::thread([fwd, clientFd, rawEntry]() {
                  relaySingleConnection(fwd, clientFd);
                  rawEntry->done.store(true);
                });
                fwd->workers.push_back(std::move(entry));
              } catch (const std::system_error&) {
                ::close(clientFd);
              }
            }
          });
        } catch (const std::system_error& err) {
          fwd->joinAndDestroy();
          return StartForwarderResult(
              0, "forward_failed", std::string("Could not start accept thread: ") + err.what());
        }

        std::shared_ptr<ForwarderInstance> previous;
        bool destroyedBeforePublish = false;
        {
          std::lock_guard lock(state->mutex);
          if (state->destroyed) {
            destroyedBeforePublish = true;
          } else {
            auto it = state->forwarders.find(forwardId);
            if (it != state->forwarders.end()) {
              previous = std::move(it->second);
            }
            state->forwarders[forwardId] = fwd;
          }
        }
        if (destroyedBeforePublish) {
          fwd->joinAndDestroy();
          return StartForwarderResult(0, "forward_failed", "Pinned TLS module was shut down.");
        }
        if (previous != nullptr) {
          previous->joinAndDestroy();
        }

        return StartForwarderResult(fwd->localPort, "", "");
#endif
      });
}

bool HybridT3PinnedTls::isForwarderAlive(const std::string& forwardId) {
  std::shared_ptr<ForwarderInstance> target;
  {
    std::lock_guard lock(state_->mutex);
    auto it = state_->forwarders.find(forwardId);
    if (it == state_->forwarders.end()) return false;
    target = it->second;
  }
  std::lock_guard fdLock(target->activeFdsMutex);
  return target->running.load() && target->listenFd >= 0;
}

bool HybridT3PinnedTls::consumeCertRejected(const std::string& forwardId) {
  std::lock_guard lock(state_->mutex);
  auto it = state_->forwarders.find(forwardId);
  if (it == state_->forwarders.end()) return false;
  return it->second->certRejected.exchange(false);
}

void HybridT3PinnedTls::stopForwarder(const std::string& forwardId) {
  std::shared_ptr<ForwarderInstance> target;
  {
    std::lock_guard lock(state_->mutex);
    auto it = state_->forwarders.find(forwardId);
    if (it == state_->forwarders.end()) return;
    target = std::move(it->second);
    state_->forwarders.erase(it);
  }
  if (target != nullptr) {
    state_->dispatchReap(std::move(target));
  }
}

void HybridT3PinnedTls::stopAllForwarders() {
  std::vector<std::shared_ptr<ForwarderInstance>> all;
  {
    std::lock_guard lock(state_->mutex);
    all.reserve(state_->forwarders.size());
    for (auto& [_, fwd] : state_->forwarders) {
      all.push_back(std::move(fwd));
    }
    state_->forwarders.clear();
  }
  for (auto& fwd : all) {
    state_->dispatchReap(std::move(fwd));
  }
}

} // namespace margelo::nitro::app::t3pinnedtls
