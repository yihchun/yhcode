#pragma once

#include <T3PinnedTls/HybridT3PinnedTlsSpec.hpp>

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace margelo::nitro::app::t3pinnedtls {

struct ForwarderInstance;

struct ForwarderRegistryState {
  std::mutex mutex;
  bool destroyed = false;
  std::unordered_map<std::string, std::shared_ptr<ForwarderInstance>> forwarders;

  struct ReaperEntry {
    std::atomic<bool> done{false};
    std::thread thread;
  };
  std::mutex reaperMutex;
  bool reapersClosed = false;
  std::vector<std::unique_ptr<ReaperEntry>> reapers;

  ~ForwarderRegistryState() { joinAllReapers(); }

  void dispatchReap(std::shared_ptr<ForwarderInstance> fwd);
  void joinAllReapers();
};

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

  bool consumeCertRejected(const std::string& forwardId) override;

  void stopForwarder(const std::string& forwardId) override;

  void stopAllForwarders() override;

private:
  std::shared_ptr<ForwarderRegistryState> state_{std::make_shared<ForwarderRegistryState>()};
};

} // namespace margelo::nitro::app::t3pinnedtls
