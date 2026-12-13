// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef NET_TOOLS_NAIVE_PREAMBLE_GETTER_H_
#define NET_TOOLS_NAIVE_PREAMBLE_GETTER_H_

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

#include "base/functional/callback.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "net/base/completion_once_callback.h"
#include "net/base/net_errors.h"
#include "net/base/request_priority.h"
#include "net/filter/source_stream.h"
#include "net/http/http_request_headers.h"
#include "net/http/http_response_headers.h"
#include "url/gurl.h"
#include "url/scheme_host_port.h"

namespace net {

class IOBuffer;

class PreambleGetter {
 public:
  struct RequestInfo {
    RequestInfo();
    ~RequestInfo();
    RequestInfo(const RequestInfo&);
    RequestInfo& operator=(const RequestInfo&);
    RequestInfo(RequestInfo&&);
    RequestInfo& operator=(RequestInfo&&);

    size_t index = 0;
    GURL url;
    std::string method;
    std::string path;
    RequestPriority priority = LOWEST;
    HttpRequestHeaders headers;
  };

  class Transport {
   public:
    struct Result {
      Result();
      Result(int net_error,
             scoped_refptr<HttpResponseHeaders> response_headers,
             std::unique_ptr<SourceStream> body_stream);
      Result(Result&&);
      Result& operator=(Result&&);
      ~Result();

      int net_error = OK;
      scoped_refptr<HttpResponseHeaders> response_headers;
      std::unique_ptr<SourceStream> body_stream;
    };

    using StartCallback = base::OnceCallback<void(Result)>;

    class Request {
     public:
      virtual ~Request() = default;
    };

    virtual ~Transport() = default;

    virtual int Start(const RequestInfo& info,
                      std::unique_ptr<Request>* out_request,
                      Result* out_result,
                      StartCallback callback) = 0;
  };

  PreambleGetter(const url::SchemeHostPort& origin,
                 std::unique_ptr<Transport> transport);
  ~PreambleGetter();
  PreambleGetter(const PreambleGetter&) = delete;
  PreambleGetter& operator=(const PreambleGetter&) = delete;

  int Start(CompletionOnceCallback callback,
            size_t preamble_index = 0,
            bool log_url = true);
  void StartOne();

 private:
  enum State {
    STATE_CONNECT_SERVER_COMPLETE,
    STATE_READ,
    STATE_READ_COMPLETE,
    STATE_NONE,
  };

  struct Request {
    Request();
    ~Request();

    std::string path;
    std::string ext;
    State next_state = STATE_NONE;
    bool log_url = true;
    std::unique_ptr<Transport::Request> transport_request;
    Transport::Result start_result;
    std::unique_ptr<SourceStream> upstream;
    scoped_refptr<IOBuffer> read_buffer;
    std::string last_content;
    CompletionOnceCallback callback;
  };

  void OnStartComplete(size_t preamble_index, Transport::Result result);
  void OnIOComplete(size_t preamble_index, int result);
  int DoLoop(size_t preamble_index, int last_io_result);
  int DoConnectServerComplete(size_t preamble_index, int result);
  void DoCallback(size_t preamble_index, int result);
  int DoRead(size_t preamble_index);
  int DoReadComplete(size_t preamble_index, int result);
  void ResetRequest(Request& req);

  void AddRootHeaders(HttpRequestHeaders& headers);
  void AddHeaders(const std::string& path,
                  const std::string& ext,
                  HttpRequestHeaders& headers);

  url::SchemeHostPort origin_;
  std::unique_ptr<Transport> transport_;

  std::vector<std::unique_ptr<Request>> requests_;
  GURL root_;
  std::string sec_ch_ua_;
  std::string sec_ch_ua_mobile_;
  std::string sec_ch_ua_platform_;
  std::string user_agent_;

  base::WeakPtrFactory<PreambleGetter> weak_ptr_factory_{this};
};

}  // namespace net
#endif  // NET_TOOLS_NAIVE_PREAMBLE_GETTER_H_
