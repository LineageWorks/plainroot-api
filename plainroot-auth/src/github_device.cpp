#include "provider_internal.hpp"

#include <plainroot/auth/github_device.h>
#include <plainroot/net/net.h>

#include <jansson.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <new>
#include <poll.h>

using plainroot::auth::Secret;

struct plainroot_auth_github_device {
  std::string client_id;
  Secret code;
  std::string user_code;
  int64_t deadline = 0;
  int64_t next_poll = 0;
  int64_t interval = 0;
  Secret access;
  int64_t access_deadline = 0;
  uint64_t account_id = 0;
  std::string login;
  plainroot_auth_result_v1 state = PLAINROOT_AUTH_AUTHORIZATION_PENDING;
};

namespace {

constexpr const char* kDeviceUrl = "https://github.com/login/device/code";
constexpr const char* kVerifyUrl = "https://github.com/login/device";
constexpr const char* kTokenUrl = "https://github.com/login/oauth/access_token";
constexpr int64_t kSecond = G_USEC_PER_SEC;
constexpr int64_t kMaxDeviceSeconds = 1800;
constexpr int64_t kMaxAccessSeconds = 24 * 3600;

using Json = std::unique_ptr<json_t, decltype(&json_decref)>;

struct Form {
  std::string value;
  ~Form() { explicit_bzero(value.data(), value.size()); }
};

struct Exchange {
  Json response{nullptr, json_decref};
  plainroot_auth_result_v1 result = PLAINROOT_AUTH_NETWORK_ERROR;
  bool done = false;
  uint32_t status = 0;
};

std::string_view text(const json_t* object, const char* field) {
  const auto* value = json_object_get(object, field);
  const char* string = json_string_value(value);
  return string != nullptr ? std::string_view(string, json_string_length(value)) : std::string_view{};
}

int64_t number(const json_t* object, const char* field) {
  return json_integer_value(json_object_get(object, field));
}

Json parse(const uint8_t* data, size_t length) {
  return {data != nullptr ? json_loadb(reinterpret_cast<const char*>(data), length,
                                       JSON_REJECT_DUPLICATES, nullptr) : nullptr,
          json_decref};
}

plainroot_net_stream_action_v1 exchange_response(const plainroot_net_event_v1* event, void* data) {
  auto& exchange = *static_cast<Exchange*>(data);
  if (event->kind != PLAINROOT_NET_EVENT_COMPLETE) return PLAINROOT_NET_STREAM_CONTINUE;
  exchange.done = true;
  if (event->outcome != PLAINROOT_NET_OUTCOME_OK) return PLAINROOT_NET_STREAM_CONTINUE;
  exchange.status = event->http_status;
  exchange.response = parse(event->data, event->data_size);
  if ((event->http_status == 200 || event->http_status == 400) &&
      json_is_object(exchange.response.get()))
    exchange.result = PLAINROOT_AUTH_OK;
  else
    exchange.result = PLAINROOT_AUTH_PROVIDER_ERROR;
  return PLAINROOT_NET_STREAM_CONTINUE;
}

plainroot_auth_result_v1 post(const char* url, Form& form, plainroot_auth_operation* operation,
                              Exchange& exchange) {
  if (plainroot::auth::operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;
  plainroot_net_client* raw = nullptr;
  if (plainroot_net_client_create_v1(nullptr, &raw) != PLAINROOT_NET_OK)
    return PLAINROOT_AUTH_NETWORK_ERROR;
  const std::unique_ptr<plainroot_net_client, decltype(&plainroot_net_client_release_v1)>
      client(raw, plainroot_net_client_release_v1);
  const plainroot_net_header_v1 headers[] = {
      {sizeof(plainroot_net_header_v1), "Accept", "application/json"},
      {sizeof(plainroot_net_header_v1), "Content-Type", "application/x-www-form-urlencoded"},
  };
  plainroot_net_request_options_v1 options{};
  options.struct_size = sizeof(options);
  options.method = "POST";
  options.url = url;
  options.headers = headers;
  options.header_count = std::size(headers);
  options.body = form.value.data();
  options.body_size = form.value.size();
  options.redirect_policy = PLAINROOT_NET_REDIRECT_NONE;
  options.maximum_response_bytes = 16 * 1024;
  options.total_timeout_ms = 15000;
  uint64_t id = 0;
  const auto submitted = plainroot_net_client_submit_v1(client.get(), &options, &id);
  explicit_bzero(form.value.data(), form.value.size());
  form.value.clear();
  if (submitted != PLAINROOT_NET_OK) return PLAINROOT_AUTH_NETWORK_ERROR;

  pollfd ready{plainroot_net_client_notification_fd_v1(client.get()), POLLIN, 0};
  while (!exchange.done) {
    if (plainroot::auth::operation_canceled(operation)) {
      (void)plainroot_net_client_cancel_v1(client.get(), id);
      return PLAINROOT_AUTH_CANCELLED;
    }
    const int result = poll(&ready, 1, 35);
    if (result < 0 && errno == EINTR) continue;
    if (result < 0 || (ready.revents & (POLLHUP | POLLERR | POLLNVAL)))
      return PLAINROOT_AUTH_NETWORK_ERROR;
    if (result > 0) {
      size_t dispatched = 0;
      if (plainroot_net_client_dispatch_v1(
              client.get(), 8, exchange_response, &exchange, &dispatched) != PLAINROOT_NET_OK)
        return PLAINROOT_AUTH_NETWORK_ERROR;
    }
  }
  return exchange.result;
}

bool valid_client_id(std::string_view id) {
  return !id.empty() && id.size() <= 128 && std::ranges::all_of(id, [](unsigned char c) {
    return g_ascii_isalnum(c) || c == '.' || c == '-' || c == '_';
  });
}

bool valid_user_code(std::string_view code) {
  if (code.size() != 9 || code[4] != '-') return false;
  for (size_t index = 0; index < code.size(); index++) {
    const unsigned char c = code[index];
    if (index != 4 && !g_ascii_isupper(c) && !g_ascii_isdigit(c)) return false;
  }
  return true;
}

bool form_code(Form& form, std::string_view code) {
  char* escaped = g_uri_escape_bytes(
      reinterpret_cast<const guint8*>(code.data()), code.size(), nullptr);
  if (!escaped) return false;
  const std::string_view part(escaped);
  try {
    form.value.append(part);
  } catch (...) {
    explicit_bzero(escaped, part.size());
    g_free(escaped);
    throw;
  }
  explicit_bzero(escaped, part.size());
  g_free(escaped);
  return true;
}

uint32_t seconds_left(int64_t timestamp, int64_t now) {
  return timestamp > now ? static_cast<uint32_t>((timestamp - now + kSecond - 1) / kSecond) : 0;
}

plainroot_auth_result_v1 end(plainroot_auth_github_device& device, plainroot_auth_result_v1 result) {
  device.code.reset();
  device.user_code.clear();
  if (result != PLAINROOT_AUTH_OK) device.access.reset();
  device.state = result;
  return result;
}

int find_account(const plainroot_auth_provider_event_v1* event, void* data) {
  if (event->kind != PLAINROOT_AUTH_PROVIDER_COMPLETE || event->http_status != 200) return 1;
  auto& device = *static_cast<plainroot_auth_github_device*>(data);
  const auto response = parse(static_cast<const uint8_t*>(event->data), event->data_size);
  const auto login = text(response.get(), "login");
  const int64_t id = number(response.get(), "id");
  if (id > 0 && !login.empty() && login.size() <= 80 &&
      std::ranges::all_of(login, [](unsigned char c) {
        return g_ascii_isalnum(c) || c == '-' || c == '[' || c == ']';
      })) {
    device.login.assign(login);
    device.account_id = static_cast<uint64_t>(id);
  }
  return 1;
}

plainroot_auth_result_v1 verify_account(plainroot_auth_github_device& device,
                                         plainroot_auth_operation* operation) {
  const plainroot_auth_provider_request_options_v1 request{
      sizeof(request), PLAINROOT_AUTH_GITHUB_ACCOUNT, nullptr, 0};
  const auto result = plainroot::auth::request_with_credential(
      PLAINROOT_AUTH_GITHUB_PAT, &request, find_account, &device, operation,
      Secret(secret_value_ref(device.access.get())));
  if (result == PLAINROOT_AUTH_OK && device.account_id != 0)
    return end(device, PLAINROOT_AUTH_OK);
  if (result == PLAINROOT_AUTH_NETWORK_ERROR || result == PLAINROOT_AUTH_CANCELLED)
    return result;
  return end(device, PLAINROOT_AUTH_PROVIDER_ERROR);
}

}  // namespace

extern "C" {

plainroot_auth_result_v1 plainroot_auth_github_device_begin_v1(
    const char* client_id, size_t client_id_size, plainroot_auth_operation* operation,
    plainroot_auth_github_device** out_device) {
  if (out_device == nullptr) return PLAINROOT_AUTH_INVALID_ARGUMENT;
  *out_device = nullptr;
  if (client_id == nullptr || !valid_client_id({client_id, client_id_size}))
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  try {
    auto device = std::make_unique<plainroot_auth_github_device>();
    device->client_id.assign(client_id, client_id_size);
    Form form{"client_id=" + device->client_id + "&scope=offline_access"};
    Exchange exchange;
    const auto result = post(kDeviceUrl, form, operation, exchange);
    if (result != PLAINROOT_AUTH_OK) return result;
    if (exchange.status != 200) return PLAINROOT_AUTH_PROVIDER_ERROR;
    const auto* response = exchange.response.get();
    const auto code = text(response, "device_code");
    const auto user_code = text(response, "user_code");
    const auto expires = number(response, "expires_in");
    const auto interval = number(response, "interval");
    if (code.size() != 40 || !plainroot::auth::valid_credential(code) ||
        !valid_user_code(user_code) || text(response, "verification_uri") != kVerifyUrl ||
        expires <= 0 || expires > kMaxDeviceSeconds || interval <= 0 || interval > expires)
      return PLAINROOT_AUTH_PROVIDER_ERROR;
    device->code.reset(secret_value_new(code.data(), code.size(), "text/plain"));
    device->user_code.assign(user_code);
    const int64_t now = g_get_monotonic_time();
    device->deadline = now + expires * kSecond;
    device->interval = interval * kSecond;
    device->next_poll = now + device->interval;
    *out_device = device.release();
    return PLAINROOT_AUTH_OK;
  } catch (const std::bad_alloc&) {
    return PLAINROOT_AUTH_OUT_OF_MEMORY;
  }
}

plainroot_auth_result_v1 plainroot_auth_github_device_get_view_v1(
    const plainroot_auth_github_device* device, plainroot_auth_github_device_view_v1* out_view) {
  if (device == nullptr || out_view == nullptr || out_view->struct_size < sizeof(*out_view))
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  *out_view = {};
  out_view->struct_size = sizeof(*out_view);
  const int64_t now = g_get_monotonic_time();
  out_view->github_account_id = device->account_id;
  if (device->state == PLAINROOT_AUTH_OK) {
    out_view->valid_for_seconds = seconds_left(device->access_deadline, now);
    std::memcpy(out_view->login, device->login.data(), device->login.size());
  } else if (device->access) {
    out_view->valid_for_seconds = seconds_left(device->access_deadline, now);
  } else if (device->code && device->state == PLAINROOT_AUTH_AUTHORIZATION_PENDING) {
    out_view->valid_for_seconds = seconds_left(device->deadline, now);
    out_view->poll_after_seconds = seconds_left(device->next_poll, now);
    if (out_view->valid_for_seconds != 0) {
      std::memcpy(out_view->verification_url, kVerifyUrl, std::strlen(kVerifyUrl));
      std::memcpy(out_view->user_code, device->user_code.data(), device->user_code.size());
    }
  }
  return PLAINROOT_AUTH_OK;
}

plainroot_auth_result_v1 plainroot_auth_github_device_poll_v1(
    plainroot_auth_github_device* device, plainroot_auth_operation* operation) {
  if (device == nullptr) return PLAINROOT_AUTH_INVALID_ARGUMENT;
  if (plainroot::auth::operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;
  if (device->state != PLAINROOT_AUTH_AUTHORIZATION_PENDING) return device->state;
  const int64_t now = g_get_monotonic_time();
  if (now >= (device->access ? device->access_deadline : device->deadline))
    return end(*device, PLAINROOT_AUTH_AUTHORIZATION_EXPIRED);
  if (device->access) return verify_account(*device, operation);
  if (now < device->next_poll) return PLAINROOT_AUTH_AUTHORIZATION_PENDING;
  try {
    Form form{"client_id=" + device->client_id +
        "&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code="};
    if (!form_code(form, plainroot::auth::secret_bytes(device->code)))
      return PLAINROOT_AUTH_OUT_OF_MEMORY;
    Exchange exchange;
    const auto result = post(kTokenUrl, form, operation, exchange);
    device->next_poll = g_get_monotonic_time() + device->interval;
    if (result != PLAINROOT_AUTH_OK) return result;
    const auto* response = exchange.response.get();
    const auto error = text(response, "error");
    if (error == "authorization_pending") return PLAINROOT_AUTH_AUTHORIZATION_PENDING;
    if (error == "slow_down") {
      const int64_t supplied = std::clamp<int64_t>(number(response, "interval"), 0, kMaxDeviceSeconds);
      device->interval = std::max(device->interval + 5 * kSecond, supplied * kSecond);
      device->next_poll = g_get_monotonic_time() + device->interval;
      return PLAINROOT_AUTH_AUTHORIZATION_PENDING;
    }
    if (error == "expired_token" || error == "token_expired")
      return end(*device, PLAINROOT_AUTH_AUTHORIZATION_EXPIRED);
    if (error == "access_denied") return end(*device, PLAINROOT_AUTH_AUTHORIZATION_DENIED);
    if (!error.empty() || exchange.status != 200)
      return end(*device, PLAINROOT_AUTH_PROVIDER_ERROR);

    const auto token = text(response, "access_token");
    const auto expires = number(response, "expires_in");
    if (!plainroot::auth::valid_credential(token) || text(response, "token_type") != "bearer" ||
        expires <= 0 || expires > kMaxAccessSeconds)
      return end(*device, PLAINROOT_AUTH_PROVIDER_ERROR);
    device->access.reset(secret_value_new(token.data(), token.size(), "text/plain"));
    device->access_deadline = now + expires * kSecond;
    device->code.reset();
    device->user_code.clear();
    return verify_account(*device, operation);
  } catch (const std::bad_alloc&) {
    return PLAINROOT_AUTH_OUT_OF_MEMORY;
  }
}

plainroot_auth_result_v1 plainroot_auth_github_device_request_v1(
    plainroot_auth_github_device* device,
    const plainroot_auth_provider_request_options_v1* options,
    plainroot_auth_provider_event_fn_v1 callback, void* user_data,
    plainroot_auth_operation* operation) {
  if (device == nullptr || options == nullptr || options->struct_size < sizeof(*options) ||
      callback == nullptr)
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  if (device->state != PLAINROOT_AUTH_OK) return device->state;
  if (g_get_monotonic_time() >= device->access_deadline)
    return end(*device, PLAINROOT_AUTH_AUTHORIZATION_EXPIRED);
  return plainroot::auth::request_with_credential(
      PLAINROOT_AUTH_GITHUB_PAT, options, callback, user_data, operation,
      Secret(secret_value_ref(device->access.get())));
}

void plainroot_auth_github_device_destroy_v1(plainroot_auth_github_device* device) {
  delete device;
}

}  // extern "C"
