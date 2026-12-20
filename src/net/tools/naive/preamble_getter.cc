// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "net/tools/naive/preamble_getter.h"

#include <string_view>
#include <utility>
#include <vector>

#include "base/check.h"
#include "base/functional/bind.h"
#include "base/logging.h"
#include "base/rand_util.h"
#include "base/strings/string_util.h"
#include "components/embedder_support/user_agent_utils.h"
#include "net/base/io_buffer.h"
#include "net/base/net_errors.h"
#include "net/filter/filter_source_stream.h"
#include "net/filter/source_stream.h"
#include "net/http/structured_headers.h"
#include "url/gurl.h"
#include "url/url_constants.h"

namespace net {

namespace {
constexpr int kBufferSize = 64 * 1024;

template <typename T>
  requires(std::is_constructible_v<net::structured_headers::Item, T>)
const std::string SerializeHeaderString(const T& value) {
  return net::structured_headers::SerializeItem(
             net::structured_headers::Item(value))
      .value_or(std::string());
}

bool ConsumeAttrValue(std::string_view input,
                      size_t* i,
                      std::string_view* out) {
  size_t pos = *i;
  while (pos < input.size() && base::IsAsciiWhitespace(input[pos])) {
    ++pos;
  }

  if (pos >= input.size() || input[pos] != '=') {
    *i = (pos < input.size()) ? pos + 1 : pos;
    return false;
  }
  ++pos;

  while (pos < input.size() && base::IsAsciiWhitespace(input[pos])) {
    ++pos;
  }

  if (pos >= input.size()) {
    *i = pos;
    return false;
  }

  if (input[pos] == '"' || input[pos] == '\'') {
    char quote = input[pos];
    ++pos;
    size_t start = pos;
    while (pos < input.size() && input[pos] != quote) {
      ++pos;
    }

    *out = input.substr(start, pos - start);
    if (pos < input.size()) {
      ++pos;
    }
  } else {
    size_t start = pos;
    while (pos < input.size() && !base::IsAsciiWhitespace(input[pos]) &&
           input[pos] != '>') {
      ++pos;
    }
    *out = input.substr(start, pos - start);
  }

  *i = pos;
  return true;
}

bool StartsWithTag(std::string_view tag, const char* name) {
  return base::StartsWith(tag, name, base::CompareCase::INSENSITIVE_ASCII);
}

std::vector<std::string_view> ExtractLinkAndScriptURLs(std::string_view html) {
  std::vector<std::string_view> results;

  size_t pos = 0;
  while (pos < html.size()) {
    size_t lt = html.find('<', pos);
    if (lt == std::string_view::npos) {
      break;
    }

    size_t gt = html.find('>', lt);
    if (gt == std::string_view::npos) {
      break;
    }

    std::string_view tag = base::TrimWhitespaceASCII(
        html.substr(lt + 1, gt - lt - 1), base::TRIM_LEADING);

    bool is_link = StartsWithTag(tag, "link");
    bool is_script = StartsWithTag(tag, "script");
    bool is_img = StartsWithTag(tag, "img");

    if (!is_link && !is_script && !is_img) {
      pos = gt + 1;
      continue;
    }

    size_t i = 0;

    while (i < tag.size()) {
      while (i < tag.size() && base::IsAsciiWhitespace(tag[i])) {
        ++i;
      }

      size_t name_start = i;
      while (i < tag.size() && !base::IsAsciiWhitespace(tag[i]) &&
             tag[i] != '=') {
        ++i;
      }

      std::string_view attr = tag.substr(name_start, i - name_start);

      std::string_view value;

      if (is_link && base::EqualsCaseInsensitiveASCII(attr, "href")) {
        if (ConsumeAttrValue(tag, &i, &value)) {
          results.push_back(value);
        }
      } else if (is_script && base::EqualsCaseInsensitiveASCII(attr, "src")) {
        if (ConsumeAttrValue(tag, &i, &value)) {
          results.push_back(value);
        }
      } else if (is_img && base::EqualsCaseInsensitiveASCII(attr, "src")) {
        if (ConsumeAttrValue(tag, &i, &value)) {
          results.push_back(value);
        }
      } else {
        size_t tmp = i;
        std::string_view dummy;
        if (ConsumeAttrValue(tag, &tmp, &dummy)) {
          i = tmp;
        } else {
          i += (i < tag.size());
        }
      }
    }

    pos = gt + 1;
  }

  return results;
}

}  // namespace

PreambleGetter::RequestInfo::RequestInfo() = default;
PreambleGetter::RequestInfo::~RequestInfo() = default;
PreambleGetter::RequestInfo::RequestInfo(const RequestInfo&) = default;
PreambleGetter::RequestInfo& PreambleGetter::RequestInfo::operator=(
    const RequestInfo&) = default;
PreambleGetter::RequestInfo::RequestInfo(RequestInfo&&) = default;
PreambleGetter::RequestInfo& PreambleGetter::RequestInfo::operator=(
    RequestInfo&&) = default;

PreambleGetter::Transport::Result::Result() = default;
PreambleGetter::Transport::Result::Result(
    int net_error,
    scoped_refptr<HttpResponseHeaders> response_headers,
    std::unique_ptr<SourceStream> body_stream)
    : net_error(net_error),
      response_headers(std::move(response_headers)),
      body_stream(std::move(body_stream)) {}
PreambleGetter::Transport::Result::Result(Result&&) = default;
PreambleGetter::Transport::Result& PreambleGetter::Transport::Result::operator=(
    Result&&) = default;
PreambleGetter::Transport::Result::~Result() = default;

PreambleGetter::Request::Request() = default;
PreambleGetter::Request::~Request() = default;

PreambleGetter::PreambleGetter(const url::SchemeHostPort& origin,
                               std::unique_ptr<Transport> transport)
    : origin_(origin), transport_(std::move(transport)) {
  CHECK(origin_.IsValid());
  CHECK_EQ(origin_.scheme(), url::kHttpsScheme);
  CHECK(transport_);
  requests_.push_back(std::make_unique<Request>());
  requests_[0]->path = "/";
  root_ = origin_.GetURL().GetAsReferrer();
  blink::UserAgentMetadata ua_metadata =
      embedder_support::GetUserAgentMetadata();
  sec_ch_ua_ = ua_metadata.SerializeBrandMajorVersionList();
  sec_ch_ua_mobile_ = SerializeHeaderString(ua_metadata.mobile);
  sec_ch_ua_platform_ = SerializeHeaderString(ua_metadata.platform);
  user_agent_ = embedder_support::GetUserAgent();
}

PreambleGetter::~PreambleGetter() = default;

void PreambleGetter::OnStartComplete(size_t preamble_index,
                                     Transport::Result result) {
  CHECK_LT(preamble_index, requests_.size());
  Request& req = *requests_[preamble_index];
  req.transport_request.reset();
  int net_error = result.net_error;
  req.start_result = std::move(result);
  OnIOComplete(preamble_index, net_error);
}

void PreambleGetter::OnIOComplete(size_t preamble_index, int result) {
  CHECK_LT(preamble_index, requests_.size());
  Request& req = *requests_[preamble_index];
  DCHECK_NE(req.next_state, STATE_NONE);
  int rv = DoLoop(preamble_index, result);
  if (rv != ERR_IO_PENDING) {
    DoCallback(preamble_index, rv);
  }
}

int PreambleGetter::DoLoop(size_t preamble_index, int last_io_result) {
  CHECK_LT(preamble_index, requests_.size());
  Request& req = *requests_[preamble_index];
  DCHECK_NE(req.next_state, STATE_NONE);
  int rv = last_io_result;
  do {
    State state = req.next_state;
    req.next_state = STATE_NONE;
    switch (state) {
      case STATE_CONNECT_SERVER_COMPLETE:
        rv = DoConnectServerComplete(preamble_index, rv);
        break;
      case STATE_READ:
        rv = DoRead(preamble_index);
        break;
      case STATE_READ_COMPLETE:
        rv = DoReadComplete(preamble_index, rv);
        break;
      default:
        rv = ERR_UNEXPECTED;
        break;
    }
  } while (rv != ERR_IO_PENDING && req.next_state != STATE_NONE);
  return rv;
}

void PreambleGetter::AddRootHeaders(HttpRequestHeaders& headers) {
  headers.SetHeader("sec-ch-ua", sec_ch_ua_);
  headers.SetHeader("sec-ch-ua-mobile", sec_ch_ua_mobile_);
  headers.SetHeader("sec-ch-ua-platform", sec_ch_ua_platform_);
  headers.SetHeader("upgrade-insecure-requests", "1");
  headers.SetHeader("user-agent", user_agent_);

  headers.SetHeader(
      "accept",
      "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/"
      "webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7");

  headers.SetHeader("sec-fetch-site", "none");
  headers.SetHeader("sec-fetch-mode", "navigate");
  headers.SetHeader("sec-fetch-user", "?1");
  headers.SetHeader("sec-fetch-dest", "document");

  headers.SetHeader("accept-encoding", "gzip, deflate, br, zstd");
  headers.SetHeader("accept-language", "en-US,en;q=0.9");
  headers.SetHeader("priority", "u=0, i");
}

void PreambleGetter::AddHeaders(const std::string& path,
                                const std::string& ext,
                                HttpRequestHeaders& headers) {
  headers.SetHeader("sec-ch-ua-platform", sec_ch_ua_platform_);
  headers.SetHeader("user-agent", user_agent_);
  headers.SetHeader("sec-ch-ua", sec_ch_ua_);
  headers.SetHeader("sec-ch-ua-mobile", sec_ch_ua_mobile_);

  if (ext == "css") {
    headers.SetHeader("accept", "text/css,*/*;q=0.1");
  } else if (ext == "js") {
    headers.SetHeader("accept", "*/*");
  } else {
    headers.SetHeader(
        "accept",
        "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8");
  }

  headers.SetHeader("sec-fetch-site", "same-origin");
  headers.SetHeader("sec-fetch-mode", "no-cors");
  if (ext == "css") {
    headers.SetHeader("sec-fetch-dest", "style");
  } else if (ext == "js") {
    headers.SetHeader("sec-fetch-dest", "script");
  } else {
    headers.SetHeader("sec-fetch-dest", "image");
  }
  headers.SetHeader("referer", root_.spec());

  headers.SetHeader("accept-encoding", "gzip, deflate, br, zstd");
  headers.SetHeader("accept-language", "en-US,en;q=0.9");
  if (ext == "css") {
    headers.SetHeader("priority", "u=0");
  } else if (ext == "js") {
    headers.SetHeader("priority", "u=2");
  } else {
    headers.SetHeader("priority", "i");
  }
}

int PreambleGetter::Start(CompletionOnceCallback callback,
                          size_t preamble_index,
                          bool log_url) {
  CHECK_LT(preamble_index, requests_.size());
  Request& req = *requests_[preamble_index];
  ResetRequest(req);
  req.next_state = STATE_CONNECT_SERVER_COMPLETE;
  req.log_url = log_url;
  req.callback = std::move(callback);

  RequestInfo info;
  info.index = preamble_index;
  info.path = req.path;
  info.url = root_.Resolve(req.path);
  if (preamble_index == 0) {
    info.method = "GET";
    AddRootHeaders(info.headers);
  } else {
    info.method = (req.ext == "css" || req.ext == "js") ? "GET" : "HEAD";
    AddHeaders(req.path, req.ext, info.headers);
  }

  if (req.path == "/" || req.ext == "css") {
    info.priority = HIGHEST;
  } else if (req.ext == "js") {
    info.priority = LOW;
  } else {
    info.priority = LOWEST;
  }

  if (log_url) {
    LOG(INFO) << "Preamble " << info.url.spec();
  }

  int rv = transport_->Start(
      info, &req.transport_request, &req.start_result,
      base::BindOnce(&PreambleGetter::OnStartComplete,
                     weak_ptr_factory_.GetWeakPtr(), preamble_index));
  if (rv == ERR_IO_PENDING) {
    return ERR_IO_PENDING;
  }

  rv = DoLoop(preamble_index, rv);
  if (rv != ERR_IO_PENDING) {
    ResetRequest(req);
  }
  return rv;
}

int PreambleGetter::DoConnectServerComplete(size_t preamble_index, int result) {
  CHECK_LT(preamble_index, requests_.size());
  Request& req = *requests_[preamble_index];
  Transport::Result start_result = std::move(req.start_result);

  if (result < 0) {
    return result;
  }
  if (!start_result.body_stream) {
    return ERR_UNEXPECTED;
  }

  if (preamble_index == 0) {
    if (!start_result.response_headers) {
      LOG(ERROR) << "Failed to get preamble response headers";
      return ERR_INVALID_ARGUMENT;
    }
    std::vector<SourceStreamType> types =
        FilterSourceStream::GetContentEncodingTypes(
            *start_result.response_headers);
    req.upstream = FilterSourceStream::CreateDecodingSourceStream(
        std::move(start_result.body_stream), types);
    if (!req.upstream) {
      return ERR_CONTENT_DECODING_FAILED;
    }
  } else {
    req.upstream = std::move(start_result.body_stream);
  }
  req.next_state = STATE_READ;
  return OK;
}

void PreambleGetter::DoCallback(size_t preamble_index, int result) {
  DCHECK_NE(result, ERR_IO_PENDING);

  CHECK_LT(preamble_index, requests_.size());
  Request& req = *requests_[preamble_index];
  CompletionOnceCallback callback = std::move(req.callback);
  ResetRequest(req);
  if (callback) {
    std::move(callback).Run(result);
  }
}

void PreambleGetter::ResetRequest(Request& req) {
  req.next_state = STATE_NONE;
  req.transport_request.reset();
  req.start_result = {};
  req.upstream.reset();
  req.read_buffer.reset();
  req.last_content.clear();
  req.callback.Reset();
}

int PreambleGetter::DoRead(size_t preamble_index) {
  CHECK_LT(preamble_index, requests_.size());
  Request& req = *requests_[preamble_index];

  req.next_state = STATE_READ_COMPLETE;
  if (!req.read_buffer) {
    req.read_buffer = base::MakeRefCounted<IOBufferWithSize>(kBufferSize);
  }
  return req.upstream->Read(
      req.read_buffer.get(), kBufferSize,
      base::BindOnce(&PreambleGetter::OnIOComplete,
                     weak_ptr_factory_.GetWeakPtr(), preamble_index));
}

int PreambleGetter::DoReadComplete(size_t preamble_index, int result) {
  if (result <= 0) {
    return result;
  }
  CHECK_LT(preamble_index, requests_.size());
  Request& req = *requests_[preamble_index];
  if (preamble_index != 0) {
    req.next_state = STATE_READ;
    return OK;
  }

  std::string_view new_data(req.read_buffer->data(),
                            static_cast<size_t>(result));
  req.last_content.append(new_data);
  std::vector<std::string_view> links =
      ExtractLinkAndScriptURLs(req.last_content);
  for (std::string_view link : links) {
    GURL gurl = root_.Resolve(link);
    if (!gurl.is_valid()) {
      continue;
    }
    if (gurl.host() != origin_.host() ||
        gurl.EffectiveIntPort() != origin_.port()) {
      continue;
    }

    std::string_view path = gurl.PathForRequestPiece();
    // Start() resolves this stored path against |root_| again. A path that
    // begins with "//" is a network-path reference there and would select a
    // different origin than the same-origin |gurl| accepted above. Validate
    // the exact URL that Start() will build, not just the original link.
    GURL resolved = root_.Resolve(path);
    if (!resolved.is_valid() || resolved.scheme() != origin_.scheme() ||
        resolved.host() != origin_.host() ||
        resolved.EffectiveIntPort() != origin_.port()) {
      continue;
    }
    bool added = false;
    for (const std::unique_ptr<Request>& r : requests_) {
      if (r->path == path) {
        added = true;
        break;
      }
    }
    if (added) {
      continue;
    }
    std::string filename = gurl.ExtractFileName();
    std::string ext;
    auto pos = filename.find_last_of('.');
    if (pos != std::string_view::npos) {
      ext = filename.substr(pos + 1);
    }

    bool ext_ok = false;
    for (const char* pat : {"css", "js", "png", "gif", "jpg", "jpeg", "webp",
                            "bmp", "avif", "jxl"}) {
      if (ext == pat) {
        ext_ok = true;
        break;
      }
    }
    if (!ext_ok) {
      continue;
    }
    requests_.push_back(std::make_unique<Request>());
    requests_.back()->path = path;
    requests_.back()->ext = ext;
    (void)Start({}, requests_.size() - 1, req.log_url);
  }
  req.last_content = new_data;
  req.next_state = STATE_READ;
  return OK;
}

void PreambleGetter::StartOne() {
  std::vector<size_t> idle_indices;
  idle_indices.reserve(requests_.size());
  for (size_t i = 0; i < requests_.size(); ++i) {
    if (requests_[i]->next_state == STATE_NONE) {
      idle_indices.push_back(i);
    }
  }
  if (idle_indices.empty()) {
    return;
  }
  size_t index =
      idle_indices[base::RandIntInclusive(0, idle_indices.size() - 1)];
  (void)Start({}, index, /*log_url=*/false);
}

}  // namespace net
