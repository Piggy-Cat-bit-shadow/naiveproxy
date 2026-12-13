// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef COMPONENTS_CRONET_NAIVE_PREAMBLE_MANAGER_H_
#define COMPONENTS_CRONET_NAIVE_PREAMBLE_MANAGER_H_

#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/threading/thread_checker.h"
#include "base/time/time.h"
#include "base/timer/timer.h"
#include "net/base/network_anonymization_key.h"
#include "net/base/network_isolation_key.h"
#include "net/log/net_log_with_source.h"
#include "net/socket/socket_tag.h"
#include "url/scheme_host_port.h"

namespace net {
class HttpNetworkSession;
class PreambleGetter;
class URLRequestContext;
}  // namespace net

namespace cronet {

class NaivePreambleManager {
 public:
  struct SlotKey {
    url::SchemeHostPort origin;
    std::string isolation_key;
    bool force_quic = false;
    net::SocketTag socket_tag;

    bool operator<(const SlotKey& other) const {
      return std::tie(origin, isolation_key, force_quic, socket_tag) <
             std::tie(other.origin, other.isolation_key, other.force_quic,
                      other.socket_tag);
    }
    bool operator==(const SlotKey& other) const = default;
  };

  using AcquireCallback =
      base::OnceCallback<void(int result,
                              net::NetworkIsolationKey network_isolation_key,
                              net::NetworkAnonymizationKey
                                  network_anonymization_key)>;

  class AcquireHandle {
   public:
    AcquireHandle(base::WeakPtr<NaivePreambleManager> manager,
                  SlotKey key,
                  AcquireCallback callback);
    AcquireHandle(const AcquireHandle&) = delete;
    AcquireHandle& operator=(const AcquireHandle&) = delete;
    ~AcquireHandle();

   private:
    friend class NaivePreambleManager;

    base::WeakPtr<AcquireHandle> GetWeakPtr() {
      return weak_factory_.GetWeakPtr();
    }
    void Detach() { active_ = false; }
    void Invoke(int result,
                net::NetworkIsolationKey nik,
                net::NetworkAnonymizationKey nak);

    base::WeakPtr<NaivePreambleManager> manager_;
    SlotKey key_;
    AcquireCallback callback_;
    bool active_ = true;
    base::WeakPtrFactory<AcquireHandle> weak_factory_{this};
  };

  static base::TimeDelta DefaultTunnelTimeout();
  static base::TimeDelta DefaultPreambleTimeout();

  static void AttachToURLRequestContext(net::URLRequestContext* context,
                                        NaivePreambleManager* manager);
  static NaivePreambleManager* FromURLRequestContext(
      net::URLRequestContext* context);
  static void DetachFromURLRequestContext(net::URLRequestContext* context);

  NaivePreambleManager(net::HttpNetworkSession* session,
                       base::TimeDelta tunnel_timeout,
                       base::TimeDelta preamble_timeout);
  NaivePreambleManager(const NaivePreambleManager&) = delete;
  NaivePreambleManager& operator=(const NaivePreambleManager&) = delete;
  ~NaivePreambleManager();

  int Acquire(const SlotKey& key,
              net::NetworkIsolationKey* out_nik,
              net::NetworkAnonymizationKey* out_nak,
              std::unique_ptr<AcquireHandle>* out_handle,
              AcquireCallback callback);

  void Reset(int abort_error);

 private:
  struct Slot {
    Slot();
    ~Slot();

    net::NetworkIsolationKey nik;
    net::NetworkAnonymizationKey nak;
    base::TimeTicks deadline;
    std::unique_ptr<net::PreambleGetter> preamble_getter;
    base::OneShotTimer preamble_timeout_timer;
    bool preamble_in_progress = false;
    std::vector<base::WeakPtr<AcquireHandle>> waiters;
  };

  void RemoveWaiter(const SlotKey& key, AcquireHandle* handle);
  void OnPreambleComplete(const SlotKey& key, int result);
  bool HasAvailableSession(const SlotKey& key,
                           const net::NetworkAnonymizationKey& nak) const;

  raw_ptr<net::HttpNetworkSession> session_;
  net::NetLogWithSource net_log_;
  base::TimeDelta tunnel_timeout_;
  base::TimeDelta preamble_timeout_;
  std::map<SlotKey, Slot> slots_;

  THREAD_CHECKER(network_thread_checker_);
  base::WeakPtrFactory<NaivePreambleManager> weak_factory_{this};
};

}  // namespace cronet

#endif  // COMPONENTS_CRONET_NAIVE_PREAMBLE_MANAGER_H_
