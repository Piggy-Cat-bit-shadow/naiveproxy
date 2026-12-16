// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "components/cronet/naive_preamble_manager.h"

#include <algorithm>
#include <utility>

#include "base/check.h"
#include "base/functional/bind.h"
#include "base/location.h"
#include "base/logging.h"
#include "base/supports_user_data.h"
#include "build/build_config.h"
#include "net/base/host_port_pair.h"
#include "net/base/net_errors.h"
#include "net/base/network_handle.h"
#include "net/base/privacy_mode.h"
#include "net/base/proxy_chain.h"
#include "net/base/schemeful_site.h"
#include "net/base/session_usage.h"
#include "net/dns/public/secure_dns_policy.h"
#include "net/filter/source_stream.h"
#include "net/http/bidirectional_stream.h"
#include "net/http/bidirectional_stream_request_info.h"
#include "net/http/http_network_session.h"
#include "net/http/http_response_info.h"
#include "net/log/net_log_source_type.h"
#include "net/quic/quic_session_key.h"
#include "net/quic/quic_session_pool.h"
#include "net/spdy/spdy_http_utils.h"
#include "net/spdy/spdy_session_key.h"
#include "net/spdy/spdy_session_pool.h"
#include "net/tools/naive/preamble_getter.h"
#include "net/url_request/url_request_context.h"

namespace cronet {

namespace {

const void* const kNaivePreambleManagerUserDataKey =
    &kNaivePreambleManagerUserDataKey;

class NaivePreambleUserData : public base::SupportsUserData::Data {
 public:
  explicit NaivePreambleUserData(NaivePreambleManager* manager)
      : manager_(manager) {}
  ~NaivePreambleUserData() override = default;

  NaivePreambleManager* manager() const { return manager_; }

 private:
  raw_ptr<NaivePreambleManager> manager_;
};

class BidirectionalStreamSourceStream
    : public net::SourceStream,
      public net::BidirectionalStream::Delegate {
 public:
  using HeadersCallback =
      base::OnceCallback<void(int result,
                              scoped_refptr<net::HttpResponseHeaders>)>;

  BidirectionalStreamSourceStream(
      std::unique_ptr<net::BidirectionalStreamRequestInfo> request_info,
      net::HttpNetworkSession* session,
      HeadersCallback headers_callback)
      : net::SourceStream(net::SourceStreamType::kNone),
        headers_callback_(std::move(headers_callback)),
        bidi_stream_(std::make_unique<net::BidirectionalStream>(
            std::move(request_info),
            session,
            /*send_request_headers_automatically=*/true,
            this)) {}

  BidirectionalStreamSourceStream(const BidirectionalStreamSourceStream&) =
      delete;
  BidirectionalStreamSourceStream& operator=(
      const BidirectionalStreamSourceStream&) = delete;
  ~BidirectionalStreamSourceStream() override = default;

  int Read(net::IOBuffer* dest_buffer,
           int buffer_size,
           net::CompletionOnceCallback callback) override {
    if (eof_) {
      return 0;
    }
    if (error_ != net::OK) {
      return error_;
    }
    int rv = bidi_stream_->ReadData(dest_buffer, buffer_size);
    if (rv == net::ERR_IO_PENDING) {
      read_callback_ = std::move(callback);
      return net::ERR_IO_PENDING;
    }
    if (rv == 0) {
      eof_ = true;
    } else if (rv < 0) {
      error_ = rv;
    }
    return rv;
  }

  std::string Description() const override { return std::string(); }

  bool MayHaveMoreBytes() const override {
    return !eof_ && error_ == net::OK;
  }

 private:
  void OnStreamReady(bool request_headers_sent) override {}

  void OnHeadersReceived(const quiche::HttpHeaderBlock& response_headers,
                         const net::ProxyInfo& used_proxy_info) override {
    net::HttpResponseInfo response_info;
    int rv = net::SpdyHeadersToHttpResponse(response_headers, &response_info);
    if (rv != net::OK) {
      OnFailed(rv);
      return;
    }
    headers_received_ = true;
    if (headers_callback_) {
      HeadersCallback cb = std::move(headers_callback_);
      std::move(cb).Run(net::OK, std::move(response_info.headers));
    }
  }

  void OnDataRead(int bytes_read) override {
    if (bytes_read == 0) {
      eof_ = true;
    } else if (bytes_read < 0) {
      error_ = bytes_read;
    }
    if (read_callback_) {
      net::CompletionOnceCallback cb = std::move(read_callback_);
      std::move(cb).Run(bytes_read);
    }
  }

  void OnDataSent() override {}

  void OnTrailersReceived(const quiche::HttpHeaderBlock& trailers) override {}

  void OnFailed(int error) override {
    error_ = error;
    if (!headers_received_) {
      if (headers_callback_) {
        HeadersCallback cb = std::move(headers_callback_);
        std::move(cb).Run(error, nullptr);
      }
      return;
    }
    if (read_callback_) {
      net::CompletionOnceCallback cb = std::move(read_callback_);
      std::move(cb).Run(error);
    }
  }

  bool headers_received_ = false;
  bool eof_ = false;
  int error_ = net::OK;
  HeadersCallback headers_callback_;
  net::CompletionOnceCallback read_callback_;
  std::unique_ptr<net::BidirectionalStream> bidi_stream_;
};

class BidirectionalStreamPreambleTransport
    : public net::PreambleGetter::Transport {
 public:
  BidirectionalStreamPreambleTransport(
      net::HttpNetworkSession* session,
      const net::NetworkIsolationKey& network_isolation_key,
      const net::NetworkAnonymizationKey& network_anonymization_key,
      bool force_quic,
      const net::SocketTag& socket_tag)
      : session_(session),
        network_isolation_key_(network_isolation_key),
        network_anonymization_key_(network_anonymization_key),
        force_quic_(force_quic),
        socket_tag_(socket_tag) {}
  BidirectionalStreamPreambleTransport(
      const BidirectionalStreamPreambleTransport&) = delete;
  BidirectionalStreamPreambleTransport& operator=(
      const BidirectionalStreamPreambleTransport&) = delete;
  ~BidirectionalStreamPreambleTransport() override = default;

  int Start(const net::PreambleGetter::RequestInfo& info,
            std::unique_ptr<Request>* out_request,
            Result* out_result,
            StartCallback callback) override {
    auto request_info = std::make_unique<net::BidirectionalStreamRequestInfo>();
    request_info->url = info.url;
    request_info->method = info.method;
    request_info->priority = info.priority;
    request_info->socket_tag = socket_tag_;
    request_info->extra_headers = info.headers;
    request_info->end_stream_on_headers = true;
    request_info->network_isolation_key = network_isolation_key_;
    request_info->network_anonymization_key = network_anonymization_key_;
    request_info->force_quic = force_quic_;

    auto pending = std::make_unique<PendingRequest>(std::move(callback));
    pending->Start(std::move(request_info), session_);
    *out_request = std::move(pending);
    return net::ERR_IO_PENDING;
  }

 private:
  class PendingRequest : public Request {
   public:
    explicit PendingRequest(StartCallback callback)
        : callback_(std::move(callback)) {}
    ~PendingRequest() override = default;

    void Start(
        std::unique_ptr<net::BidirectionalStreamRequestInfo> request_info,
        net::HttpNetworkSession* session) {
      stream_ = std::make_unique<BidirectionalStreamSourceStream>(
          std::move(request_info), session,
          base::BindOnce(&PendingRequest::OnHeaders,
                         weak_factory_.GetWeakPtr()));
    }

   private:
    void OnHeaders(int result,
                   scoped_refptr<net::HttpResponseHeaders> response_headers) {
      StartCallback cb = std::move(callback_);
      if (result != net::OK) {
        stream_.reset();
        if (cb) {
          std::move(cb).Run(Result(result, nullptr, nullptr));
        }
        return;
      }
      std::unique_ptr<net::SourceStream> body_stream = std::move(stream_);
      if (cb) {
        std::move(cb).Run(Result(net::OK, std::move(response_headers),
                                 std::move(body_stream)));
      }
    }

    StartCallback callback_;
    std::unique_ptr<BidirectionalStreamSourceStream> stream_;
    base::WeakPtrFactory<PendingRequest> weak_factory_{this};
  };

  raw_ptr<net::HttpNetworkSession> session_;
  net::NetworkIsolationKey network_isolation_key_;
  net::NetworkAnonymizationKey network_anonymization_key_;
  bool force_quic_;
  net::SocketTag socket_tag_;
};

void RotateSlotKeys(net::NetworkIsolationKey* out_nik,
                    net::NetworkAnonymizationKey* out_nak) {
  net::SchemefulSite transient_site;
  *out_nik = net::NetworkIsolationKey(transient_site, transient_site);
  *out_nak = net::NetworkAnonymizationKey::CreateFromNetworkIsolationKey(
      *out_nik);
}

}  // namespace

NaivePreambleManager::AcquireHandle::AcquireHandle(
    base::WeakPtr<NaivePreambleManager> manager,
    SlotKey key,
    AcquireCallback callback)
    : manager_(std::move(manager)),
      key_(std::move(key)),
      callback_(std::move(callback)) {}

NaivePreambleManager::AcquireHandle::~AcquireHandle() {
  if (active_ && manager_) {
    manager_->RemoveWaiter(key_, this);
  }
}

void NaivePreambleManager::AcquireHandle::Invoke(
    int result,
    net::NetworkIsolationKey nik,
    net::NetworkAnonymizationKey nak) {
  active_ = false;
  if (callback_) {
    AcquireCallback cb = std::move(callback_);
    std::move(cb).Run(result, std::move(nik), std::move(nak));
  }
}

NaivePreambleManager::Slot::Slot() = default;
NaivePreambleManager::Slot::~Slot() = default;

// static
base::TimeDelta NaivePreambleManager::DefaultTunnelTimeout() {
#if BUILDFLAG(IS_ANDROID) || BUILDFLAG(IS_IOS)
  return base::Seconds(600);
#else
  return base::Seconds(1800);
#endif
}

// static
base::TimeDelta NaivePreambleManager::DefaultPreambleTimeout() {
  return base::Seconds(15);
}

// static
void NaivePreambleManager::AttachToURLRequestContext(
    net::URLRequestContext* context,
    NaivePreambleManager* manager) {
  CHECK(context);
  context->SetUserData(kNaivePreambleManagerUserDataKey,
                       std::make_unique<NaivePreambleUserData>(manager));
}

// static
NaivePreambleManager* NaivePreambleManager::FromURLRequestContext(
    net::URLRequestContext* context) {
  if (!context) {
    return nullptr;
  }
  auto* data = static_cast<NaivePreambleUserData*>(
      context->GetUserData(kNaivePreambleManagerUserDataKey));
  return data ? data->manager() : nullptr;
}

// static
void NaivePreambleManager::DetachFromURLRequestContext(
    net::URLRequestContext* context) {
  if (context) {
    context->RemoveUserData(kNaivePreambleManagerUserDataKey);
  }
}

NaivePreambleManager::NaivePreambleManager(net::HttpNetworkSession* session,
                                           base::TimeDelta tunnel_timeout,
                                           base::TimeDelta preamble_timeout)
    : session_(session),
      net_log_(net::NetLogWithSource::Make(session->net_log(),
                                           net::NetLogSourceType::NONE)),
      tunnel_timeout_(tunnel_timeout.is_positive() ? tunnel_timeout
                                                   : DefaultTunnelTimeout()),
      preamble_timeout_(preamble_timeout.is_positive()
                            ? preamble_timeout
                            : DefaultPreambleTimeout()) {
  DCHECK(session_);
}

NaivePreambleManager::~NaivePreambleManager() {
  DCHECK_CALLED_ON_VALID_THREAD(network_thread_checker_);
  Reset(net::ERR_ABORTED);
}

int NaivePreambleManager::Acquire(const SlotKey& key,
                                  net::NetworkIsolationKey* out_nik,
                                  net::NetworkAnonymizationKey* out_nak,
                                  std::unique_ptr<AcquireHandle>* out_handle,
                                  AcquireCallback callback) {
  DCHECK_CALLED_ON_VALID_THREAD(network_thread_checker_);

  Slot& slot = slots_[key];
  base::TimeTicks now = base::TimeTicks::Now();

  if (slot.preamble_in_progress) {
    auto handle = std::make_unique<AcquireHandle>(weak_factory_.GetWeakPtr(),
                                                  key, std::move(callback));
    slot.waiters.push_back(handle->GetWeakPtr());
    *out_handle = std::move(handle);
    return net::ERR_IO_PENDING;
  }

  if (now < slot.deadline && HasAvailableSession(key, slot.nak)) {
    if (slot.preamble_getter) {
      slot.preamble_getter->StartOne();
    }
    *out_nik = slot.nik;
    *out_nak = slot.nak;
    return net::OK;
  }

  RotateSlotKeys(&slot.nik, &slot.nak);
  slot.deadline = now + tunnel_timeout_;
  slot.preamble_in_progress = true;
  slot.preamble_getter = std::make_unique<net::PreambleGetter>(
      key.origin, std::make_unique<BidirectionalStreamPreambleTransport>(
                      session_, slot.nik, slot.nak, key.force_quic,
                      key.socket_tag));

  int rv = slot.preamble_getter->Start(
      base::BindOnce(&NaivePreambleManager::OnPreambleComplete,
                     weak_factory_.GetWeakPtr(), key),
      /*preamble_index=*/0, /*log_url=*/false);
  if (rv != net::ERR_IO_PENDING) {
    OnPreambleComplete(key, rv);
    *out_nik = slot.nik;
    *out_nak = slot.nak;
    return net::OK;
  }

  slot.preamble_timeout_timer.Start(
      FROM_HERE, preamble_timeout_,
      base::BindOnce(&NaivePreambleManager::OnPreambleComplete,
                     weak_factory_.GetWeakPtr(), key, net::ERR_TIMED_OUT));

  auto handle = std::make_unique<AcquireHandle>(weak_factory_.GetWeakPtr(), key,
                                                std::move(callback));
  slot.waiters.push_back(handle->GetWeakPtr());
  *out_handle = std::move(handle);
  return net::ERR_IO_PENDING;
}

void NaivePreambleManager::Reset(int abort_error) {
  DCHECK_CALLED_ON_VALID_THREAD(network_thread_checker_);

  std::map<SlotKey, Slot> slots = std::move(slots_);
  slots_.clear();

  std::vector<base::WeakPtr<AcquireHandle>> waiters;
  for (auto& [key, slot] : slots) {
    slot.preamble_timeout_timer.Stop();
    for (auto& waiter : slot.waiters) {
      if (waiter) {
        waiter->Detach();
        waiters.push_back(std::move(waiter));
      }
    }
  }
  slots.clear();

  for (const auto& waiter : waiters) {
    if (waiter) {
      waiter->Invoke(abort_error, {}, {});
    }
  }
}

void NaivePreambleManager::RemoveWaiter(const SlotKey& key,
                                        AcquireHandle* handle) {
  DCHECK_CALLED_ON_VALID_THREAD(network_thread_checker_);
  auto it = slots_.find(key);
  if (it == slots_.end()) {
    return;
  }
  auto& waiters = it->second.waiters;
  std::erase_if(waiters, [handle](const base::WeakPtr<AcquireHandle>& entry) {
    return !entry || entry.get() == handle;
  });
}

void NaivePreambleManager::OnPreambleComplete(const SlotKey& key, int result) {
  DCHECK_CALLED_ON_VALID_THREAD(network_thread_checker_);
  auto it = slots_.find(key);
  if (it == slots_.end()) {
    return;
  }
  Slot& slot = it->second;
  if (!slot.preamble_in_progress) {
    return;
  }
  slot.preamble_timeout_timer.Stop();
  slot.preamble_in_progress = false;
  if (result != net::OK) {
    slot.preamble_getter.reset();
    LOG(WARNING) << "Preamble error: " << net::ErrorToShortString(result);
  }

  net::NetworkIsolationKey nik = slot.nik;
  net::NetworkAnonymizationKey nak = slot.nak;
  std::vector<base::WeakPtr<AcquireHandle>> waiters = std::move(slot.waiters);
  slot.waiters.clear();
  for (const auto& waiter : waiters) {
    if (waiter) {
      waiter->Detach();
    }
  }
  for (const auto& waiter : waiters) {
    if (waiter) {
      waiter->Invoke(net::OK, nik, nak);
    }
  }
}

bool NaivePreambleManager::HasAvailableSession(
    const SlotKey& key,
    const net::NetworkAnonymizationKey& nak) const {
  DCHECK_CALLED_ON_VALID_THREAD(network_thread_checker_);
  if (key.force_quic) {
    net::QuicSessionKey quic_key(
        net::HostPortPair::FromSchemeHostPort(key.origin),
        net::PRIVACY_MODE_DISABLED, net::ProxyChain::Direct(),
        net::SessionUsage::kDestination, key.socket_tag, nak,
        net::SecureDnsPolicy::kAllow, /*require_dns_https_alpn=*/false,
        /*disable_cert_verification_network_fetches=*/false,
        net::handles::kInvalidNetworkHandle);
    return session_->quic_session_pool()->CanUseExistingSession(quic_key,
                                                                key.origin);
  }
  net::SpdySessionKey spdy_key(
      net::HostPortPair::FromSchemeHostPort(key.origin),
      net::PRIVACY_MODE_DISABLED, net::ProxyChain::Direct(),
      net::SessionUsage::kDestination, key.socket_tag, nak,
      net::SecureDnsPolicy::kAllow,
      /*disable_cert_verification_network_fetches=*/false,
      net::handles::kInvalidNetworkHandle);
  if (session_->spdy_session_pool()->FindAvailableSession(
          spdy_key, /*enable_ip_based_pooling_for_h2=*/true,
          /*is_websocket=*/false, net_log_)) {
    return true;
  }
  if (session_->IsQuicEnabled()) {
    net::QuicSessionKey quic_key(
        net::HostPortPair::FromSchemeHostPort(key.origin),
        net::PRIVACY_MODE_DISABLED, net::ProxyChain::Direct(),
        net::SessionUsage::kDestination, key.socket_tag, nak,
        net::SecureDnsPolicy::kAllow, /*require_dns_https_alpn=*/false,
        /*disable_cert_verification_network_fetches=*/false,
        net::handles::kInvalidNetworkHandle);
    return session_->quic_session_pool()->CanUseExistingSession(quic_key,
                                                                key.origin);
  }
  return false;
}

}  // namespace cronet
