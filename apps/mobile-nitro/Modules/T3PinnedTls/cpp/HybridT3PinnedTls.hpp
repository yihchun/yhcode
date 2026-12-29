#pragma once

#include <T3PinnedTls/HybridT3PinnedTlsSpec.hpp>

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace margelo::nitro::app::t3pinnedtls {

struct ForwarderInstance;

class HybridT3PinnedTls : public HybridT3PinnedTlsSpec {
public:
  HybridT3PinnedTls() = default;
  ~HybridT3PinnedTls() override;

  PinnedTlsCapabilities getCapabilities() override;

  Promise<KeyPinProbeResponse> probeKeyPin(
      const std::string& host,
      double port,
      const std::string& requestJson,
      const std::string& expectedCertDerBase64,
      double timeoutMs) override;

  Promise<StartForwarderResult> startForwarder(
      const std::string& forwardId,
      const std::string& host,
      double port,
      const std::string& certDerBase64,
      double timeoutMs) override;

  bool isForwarderAlive(const std::string& forwardId) override;

  void stopForwarder(const std::string& forwardId) override;

  void stopAllForwarders() override;

private:
  std::mutex forwardersMutex_;
  std::unordered_map<std::string, std::shared_ptr<ForwarderInstance>> forwarders_;
};

} // namespace margelo::nitro::app::t3pinnedtls
