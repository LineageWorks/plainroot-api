#include "oauth_store.hpp"
#include "provider_internal.hpp"

#include <plainroot/auth/github_device.h>
#include <plainroot/net/net.h>

#include <jansson.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <new>
#include <poll.h>

using plainroot::auth::Secret;

struct GitHubIdentity {
  std::string login;
  uint64_t account_id = 0;
};

struct plainroot_auth_github_device {
  std::string client_id;
  Secret code;
  std::string user_code;
  int64_t deadline = 0;
  int64_t next_poll = 0;
  int64_t interval = 0;
  Secret access;
  int64_t access_deadline = 0;
  Secret refresh;
  int64_t refresh_expires = 0;
  GitHubIdentity identity;
  std::string save_target;
  uint64_t save_base_generation = 0;
  plainroot::auth::OAuthGeneration save_base_expected_generation;
  uint64_t save_generation = 0;
  plainroot_auth_result_v1 state = PLAINROOT_AUTH_AUTHORIZATION_PENDING;
};

namespace {

constexpr const char* kDeviceUrl = "https://github.com/login/device/code";
constexpr const char* kVerifyUrl = "https://github.com/login/device";
constexpr const char* kTokenUrl = "https://github.com/login/oauth/access_token";
constexpr int64_t kSecond = G_USEC_PER_SEC;
constexpr int64_t kMaxDeviceSeconds = 1800;
constexpr int64_t kMaxAccessSeconds = 24 * 3600;
constexpr int64_t kMaxRefreshSeconds = 366 * 24 * 3600;

using Json = std::unique_ptr<json_t, decltype(&json_decref)>;

struct Form {
  std::string value;
  ~Form() { explicit_bzero(value.data(), value.size()); }
};

struct Exchange {
  Json response{nullptr, json_decref};
  plainroot_auth_result_v1 result = PLAINROOT_AUTH_NETWORK_ERROR;
  bool submitted = false;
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
  exchange.submitted = true;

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
  if (result != PLAINROOT_AUTH_OK) {
    device.access.reset();
    device.refresh.reset();
  }
  device.state = result;
  return result;
}

int find_account(const plainroot_auth_provider_event_v1* event, void* data) {
  if (event->kind != PLAINROOT_AUTH_PROVIDER_COMPLETE || event->http_status != 200) return 1;
  auto& identity = *static_cast<GitHubIdentity*>(data);
  const auto response = parse(static_cast<const uint8_t*>(event->data), event->data_size);
  const auto login = text(response.get(), "login");
  const int64_t id = number(response.get(), "id");
  if (id > 0 && !login.empty() && login.size() <= 80 &&
      std::ranges::all_of(login, [](unsigned char c) {
        return g_ascii_isalnum(c) || c == '-' || c == '[' || c == ']';
      })) {
    identity.login.assign(login);
    identity.account_id = static_cast<uint64_t>(id);
  }
  return 1;
}

plainroot_auth_result_v1 read_account(const Secret& access, GitHubIdentity& identity,
                                     plainroot_auth_operation* operation) {
  const plainroot_auth_provider_request_options_v1 request{
      sizeof(request), PLAINROOT_AUTH_GITHUB_ACCOUNT, nullptr, 0};
  const auto result = plainroot::auth::request_with_credential(
      PLAINROOT_AUTH_GITHUB_PAT, &request, find_account, &identity, operation,
      Secret(secret_value_ref(access.get())));
  if (result == PLAINROOT_AUTH_OK && identity.account_id == 0)
    return PLAINROOT_AUTH_PROVIDER_ERROR;
  return result;
}

plainroot_auth_result_v1 verify_account(plainroot_auth_github_device& device,
                                        plainroot_auth_operation* operation) {
  const auto result = read_account(device.access, device.identity, operation);
  if (result == PLAINROOT_AUTH_NETWORK_ERROR || result == PLAINROOT_AUTH_CANCELLED)
    return result;
  return end(device, result);
}

struct TokenPair {
  Secret access;
  Secret refresh;
  int64_t access_deadline = 0;
  int64_t refresh_expires = 0;
};

bool read_tokens(const json_t* response, int64_t started, TokenPair& pair) {
  const auto access = text(response, "access_token");
  const auto refresh = text(response, "refresh_token");
  const auto expires = number(response, "expires_in");
  const auto refresh_expires = number(response, "refresh_token_expires_in");
  if (text(response, "token_type") != "bearer" ||
      !plainroot::auth::valid_credential(access) || !plainroot::auth::valid_credential(refresh) ||
      expires <= 0 || expires > kMaxAccessSeconds ||
      refresh_expires <= 0 || refresh_expires > kMaxRefreshSeconds)
    return false;
  pair.access.reset(secret_value_new(access.data(), access.size(), "text/plain"));
  pair.refresh.reset(secret_value_new(refresh.data(), refresh.size(), "text/plain"));
  pair.access_deadline = started + expires * kSecond;
  pair.refresh_expires = g_get_real_time() / kSecond + refresh_expires;
  return true;
}

}  // namespace

plainroot_auth_result_v1 plainroot::auth::github_oauth_access(
    const plainroot_auth_profile& profile, plainroot_auth_operation* operation, Secret& access) {
  try {
    OAuthProfileLock lock;
    const auto acquired = lock.acquire(profile, operation);
    if (acquired != PLAINROOT_AUTH_OK) return acquired;
    OAuthRecord record;
    const auto read = read_oauth_record(profile, operation, record);
    if (read != PLAINROOT_AUTH_OK) {
      invalidate_oauth_cache(profile);
      return read;
    }
    if (record.pending || record.refresh_expires <= g_get_real_time() / kSecond) {
      invalidate_oauth_cache(profile);
      return PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;
    }
    const auto generation = check_oauth_generation(profile, record);
    if (generation != PLAINROOT_AUTH_OK) {
      invalidate_oauth_cache(profile);
      return generation;
    }
    access = cached_oauth_access(profile, record);
    if (access) return PLAINROOT_AUTH_OK;

    Form form{"client_id=" + record.client_id + "&grant_type=refresh_token&refresh_token="};
    if (!form_code(form, secret_bytes(record.refresh))) return PLAINROOT_AUTH_OUT_OF_MEMORY;
    if (operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;
    uint64_t next_generation = 0;
    if (!new_oauth_generation(next_generation) || next_generation == record.generation)
      return PLAINROOT_AUTH_SYSTEM_ERROR;
    const auto reserved = write_oauth_generation(profile, {next_generation});
    if (reserved != PLAINROOT_AUTH_OK) return reserved;
    record.pending = true;
    const auto pending = write_oauth_record(profile, nullptr, record);
    if (pending != PLAINROOT_AUTH_OK) {
      return write_oauth_generation(profile, {record.generation}) == PLAINROOT_AUTH_OK
          ? pending : PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;
    }

    // The expected generation now prevents reusing the old grant. Record the
    // bounded exchange's outcome even if the caller stops waiting.
    const auto now = g_get_monotonic_time();
    Exchange exchange;
    const auto exchanged = post(kTokenUrl, form, nullptr, exchange);
    if (!exchange.submitted) {
      // A rejected local submission cannot have consumed the old grant.
      record.pending = false;
      return write_oauth_record(profile, nullptr, record) == PLAINROOT_AUTH_OK &&
          write_oauth_generation(profile, {record.generation}) == PLAINROOT_AUTH_OK
          ? exchanged : PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;
    }
    TokenPair pair;
    if (exchanged != PLAINROOT_AUTH_OK || exchange.status != 200 ||
        !read_tokens(exchange.response.get(), now, pair) ||
        secret_bytes(pair.refresh) == secret_bytes(record.refresh))
      return PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;
    GitHubIdentity identity;
    if (read_account(pair.access, identity, nullptr) != PLAINROOT_AUTH_OK ||
        identity.account_id != record.account_id)
      return PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;

    record.generation = next_generation;
    record.pending = false;
    record.refresh = std::move(pair.refresh);
    record.refresh_expires = pair.refresh_expires;
    const auto stored = write_oauth_record(profile, nullptr, record);
    if (stored != PLAINROOT_AUTH_OK) return PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;
    cache_oauth_access(profile, record, pair.access, pair.access_deadline);
    if (operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;
    access = std::move(pair.access);
    return PLAINROOT_AUTH_OK;
  } catch (const std::bad_alloc&) {
    return PLAINROOT_AUTH_OUT_OF_MEMORY;
  }
}

extern "C" {

plainroot_auth_result_v1 plainroot_auth_github_device_begin_v1(
    const char* client_id, size_t client_id_size, plainroot_auth_operation* operation,
    plainroot_auth_github_device** out_device) {
  if (out_device == nullptr) return PLAINROOT_AUTH_INVALID_ARGUMENT;
  *out_device = nullptr;
  if (client_id == nullptr || !plainroot::auth::valid_github_client_id({client_id, client_id_size}))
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
  out_view->github_account_id = device->identity.account_id;
  if (device->state == PLAINROOT_AUTH_OK) {
    out_view->valid_for_seconds = seconds_left(device->access_deadline, now);
    std::memcpy(out_view->login, device->identity.login.data(), device->identity.login.size());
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

    TokenPair pair;
    if (!read_tokens(response, now, pair)) return end(*device, PLAINROOT_AUTH_PROVIDER_ERROR);
    device->access = std::move(pair.access);
    device->refresh = std::move(pair.refresh);
    device->access_deadline = pair.access_deadline;
    device->refresh_expires = pair.refresh_expires;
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

plainroot_auth_result_v1 plainroot_auth_github_device_save_v1(
    plainroot_auth_github_device* device, const plainroot_auth_profile* profile,
    plainroot_auth_operation* operation) {
  if (device == nullptr || profile == nullptr || profile->provider != PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE)
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  if (device->state != PLAINROOT_AUTH_OK) return device->state;
  if (!device->save_target.empty() && device->save_target != profile->name)
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  try {
    plainroot::auth::OAuthProfileLock lock;
    const auto acquired = lock.acquire(*profile, operation);
    if (acquired != PLAINROOT_AUTH_OK) return acquired;
    plainroot::auth::OAuthRecord previous;
    const auto read = plainroot::auth::read_oauth_record(*profile, operation, previous);
    if (read != PLAINROOT_AUTH_OK && read != PLAINROOT_AUTH_MISSING) return read;
    plainroot::auth::OAuthGeneration expected;
    const auto read_expected = plainroot::auth::read_oauth_generation(*profile, expected);
    if (read_expected == PLAINROOT_AUTH_MISSING) expected = {previous.generation};
    else if (read_expected != PLAINROOT_AUTH_OK) return read_expected;
    if (read == PLAINROOT_AUTH_OK && !expected.removed &&
        (previous.account_id != device->identity.account_id || previous.client_id != device->client_id))
      return PLAINROOT_AUTH_ACCOUNT_MISMATCH;
    if (!device->refresh) {
      return read == PLAINROOT_AUTH_OK && !previous.pending &&
          (!previous.generation_required || read_expected == PLAINROOT_AUTH_OK) &&
          expected == plainroot::auth::OAuthGeneration{previous.generation}
          ? PLAINROOT_AUTH_OK : PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;
    }
    if (device->refresh_expires <= g_get_real_time() / kSecond)
      return PLAINROOT_AUTH_AUTHORIZATION_EXPIRED;

    if (device->save_target.empty()) {
      if (!plainroot::auth::new_oauth_generation(device->save_generation) ||
          device->save_generation == expected.value ||
          device->save_generation == previous.generation)
        return PLAINROOT_AUTH_SYSTEM_ERROR;
      device->save_base_generation = previous.generation;
      device->save_base_expected_generation = expected;
      device->save_target = profile->name;
    }
    const plainroot::auth::OAuthGeneration saving{device->save_generation};
    if (read == PLAINROOT_AUTH_OK && !previous.pending && previous.generation == device->save_generation &&
        read_expected == PLAINROOT_AUTH_OK && expected == saving &&
        plainroot::auth::secret_bytes(previous.refresh) == plainroot::auth::secret_bytes(device->refresh)) {
      device->refresh.reset();
      return PLAINROOT_AUTH_OK;
    }
    if (previous.generation != device->save_base_generation ||
        (expected != device->save_base_expected_generation && expected != saving))
      return PLAINROOT_AUTH_PROFILE_BUSY;
    plainroot::auth::OAuthRecord record{
        device->client_id, device->identity.account_id, device->save_generation, device->refresh_expires,
        false, Secret(secret_value_ref(device->refresh.get()))};
    if (plainroot::auth::operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;
    const auto registered = plainroot::auth::write_oauth_generation(*profile, saving);
    if (registered != PLAINROOT_AUTH_OK) return registered;
    const auto stored = plainroot::auth::write_oauth_record(*profile, operation, record);
    if (stored != PLAINROOT_AUTH_OK) {
      if (stored != PLAINROOT_AUTH_OUTCOME_UNKNOWN &&
          plainroot::auth::write_oauth_generation(*profile, device->save_base_expected_generation) !=
              PLAINROOT_AUTH_OK)
        return PLAINROOT_AUTH_OUTCOME_UNKNOWN;
      return stored;
    }
    device->refresh.reset();
    if (g_get_monotonic_time() < device->access_deadline)
      plainroot::auth::cache_oauth_access(*profile, record, device->access, device->access_deadline);
    return PLAINROOT_AUTH_OK;
  } catch (const std::bad_alloc&) {
    return PLAINROOT_AUTH_OUT_OF_MEMORY;
  }
}

void plainroot_auth_github_device_destroy_v1(plainroot_auth_github_device* device) {
  delete device;
}

}  // extern "C"
