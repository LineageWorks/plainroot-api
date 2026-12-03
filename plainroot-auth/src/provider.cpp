#include "oauth_store.hpp"
#include "provider_internal.hpp"

#include <plainroot/auth/provider.h>
#include <plainroot/net/net.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

struct Route {
  uint32_t provider;
  const char* method;
  const char* url;
  size_t body_limit;
  size_t response_limit;
  uint32_t timeout_ms;
  plainroot_net_response_mode_v1 response_mode;
};

const Route* provider_route(uint32_t action) {
  static constexpr Route openai{
      PLAINROOT_AUTH_OPENAI_API_KEY, "POST", "https://api.openai.com/v1/responses",
      128 * 1024, 512 * 1024, 120000, PLAINROOT_NET_RESPONSE_STREAMED,
  };
  static constexpr Route github{
      PLAINROOT_AUTH_GITHUB_PAT, "GET", "https://api.github.com/user",
      0, 64 * 1024, 15000, PLAINROOT_NET_RESPONSE_BUFFERED,
  };
  static constexpr Route github_repositories{
      PLAINROOT_AUTH_GITHUB_PAT, "GET", "https://api.github.com/user/repos?sort=updated&per_page=30",
      0, 512 * 1024, 15000, PLAINROOT_NET_RESPONSE_BUFFERED,
  };
  switch (action) {
    case PLAINROOT_AUTH_OPENAI_RESPONSES: return &openai;
    case PLAINROOT_AUTH_GITHUB_ACCOUNT: return &github;
    case PLAINROOT_AUTH_GITHUB_RECENT_REPOSITORIES: return &github_repositories;
    default: return nullptr;
  }
}

const Route* checked_route(uint32_t provider,
                           const plainroot_auth_provider_request_options_v1* options,
                           plainroot_auth_provider_event_fn_v1 callback) {
  if (options == nullptr || options->struct_size < sizeof(*options) || callback == nullptr)
    return nullptr;
  const auto* route = provider_route(options->action);
  if (route == nullptr || route->provider != provider || options->body_size > route->body_limit ||
      (route->body_limit != 0 && (options->body == nullptr || options->body_size == 0)))
    return nullptr;
  return route;
}

struct AuthHeader {
  std::array<char, 1032> bytes{};
  explicit AuthHeader(std::string_view value) {
    constexpr std::string_view bearer = "Bearer ";
    std::ranges::copy(bearer, bytes.begin());
    std::ranges::copy(value, bytes.begin() + bearer.size());
  }
  ~AuthHeader() { explicit_bzero(bytes.data(), bytes.size()); }
};

bool is_event_stream(const plainroot_net_event_v1& event) {
  for (size_t i = 0; i < event.header_count; ++i) {
    const auto& header = event.headers[i];
    if (g_ascii_strcasecmp(header.name, "Content-Type") != 0) continue;
    std::string_view type(header.value);
    type = type.substr(0, type.find(';'));
    while (type.starts_with(' ') || type.starts_with('\t')) type.remove_prefix(1);
    while (type.ends_with(' ') || type.ends_with('\t')) type.remove_suffix(1);
    constexpr std::string_view expected = "text/event-stream";
    return type.size() == expected.size() &&
        g_ascii_strncasecmp(type.data(), expected.data(), expected.size()) == 0;
  }
  return false;
}

struct Delivery {
  plainroot_auth_provider_event_fn_v1 callback;
  void* user_data;
  bool done = false;
  plainroot_auth_result_v1 result = PLAINROOT_AUTH_OK;
};

plainroot_net_stream_action_v1 dispatch(const plainroot_net_event_v1* event, void* data) {
  auto& delivery = *static_cast<Delivery*>(data);
  if (delivery.done) return PLAINROOT_NET_STREAM_CANCEL;
  plainroot_auth_provider_event_v1 output{
      sizeof(output), 0, event->http_status, 0, event->data, event->data_size};
  switch (event->kind) {
    case PLAINROOT_NET_EVENT_HEADERS:
      output.kind = PLAINROOT_AUTH_PROVIDER_HEADERS;
      output.event_stream = is_event_stream(*event);
      break;
    case PLAINROOT_NET_EVENT_DATA:
      output.kind = PLAINROOT_AUTH_PROVIDER_DATA;
      break;
    case PLAINROOT_NET_EVENT_COMPLETE:
      delivery.done = true;
      if (event->outcome != PLAINROOT_NET_OUTCOME_OK) {
        delivery.result = event->outcome == PLAINROOT_NET_OUTCOME_RESPONSE_TOO_LARGE
            ? PLAINROOT_AUTH_RESPONSE_TOO_LARGE : PLAINROOT_AUTH_NETWORK_ERROR;
        return PLAINROOT_NET_STREAM_CONTINUE;
      }
      output.kind = PLAINROOT_AUTH_PROVIDER_COMPLETE;
      break;
    default:
      return PLAINROOT_NET_STREAM_CONTINUE;
  }
  try {
    if (delivery.callback(&output, delivery.user_data)) return PLAINROOT_NET_STREAM_CONTINUE;
    delivery.result = PLAINROOT_AUTH_CANCELLED;
  } catch (...) {
    delivery.result = PLAINROOT_AUTH_SYSTEM_ERROR;
  }
  delivery.done = true;
  return PLAINROOT_NET_STREAM_CANCEL;
}

struct OAuthDelivery {
  const plainroot_auth_profile* profile;
  plainroot_auth_provider_event_fn_v1 callback;
  void* user_data;
};

int dispatch_oauth(const plainroot_auth_provider_event_v1* event, void* data) {
  const auto& delivery = *static_cast<OAuthDelivery*>(data);
  if (event->kind == PLAINROOT_AUTH_PROVIDER_COMPLETE && event->http_status == 401)
    plainroot::auth::invalidate_oauth_cache(*delivery.profile);
  return delivery.callback(event, delivery.user_data);
}

bool write_all(int fd, std::string_view text) {
  while (!text.empty()) {
    const auto count = write(fd, text.data(), text.size());
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return false;
    text.remove_prefix(static_cast<size_t>(count));
  }
  return true;
}

}  // namespace

plainroot_auth_result_v1 plainroot::auth::request_with_credential(
    uint32_t provider, const plainroot_auth_provider_request_options_v1* options,
    plainroot_auth_provider_event_fn_v1 callback, void* user_data,
    plainroot_auth_operation* operation, Secret credential) {
  const auto* route = checked_route(provider, options, callback);
  if (route == nullptr) return PLAINROOT_AUTH_INVALID_ARGUMENT;
  if (operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;
  if (!valid_credential(secret_bytes(credential))) return PLAINROOT_AUTH_INVALID_ARGUMENT;

  plainroot_net_client* raw = nullptr;
  if (plainroot_net_client_create_v1(nullptr, &raw) != PLAINROOT_NET_OK)
    return PLAINROOT_AUTH_NETWORK_ERROR;
  const std::unique_ptr<plainroot_net_client, decltype(&plainroot_net_client_release_v1)>
      client(raw, plainroot_net_client_release_v1);

  uint64_t request_id = 0;
  {
    const AuthHeader authorization(plainroot::auth::secret_bytes(credential));
    credential.reset();
    const plainroot_net_header_v1 openai[] = {
        {sizeof(plainroot_net_header_v1), "Authorization", authorization.bytes.data()},
        {sizeof(plainroot_net_header_v1), "Content-Type", "application/json"},
        {sizeof(plainroot_net_header_v1), "Accept", "text/event-stream"},
    };
    const plainroot_net_header_v1 github[] = {
        {sizeof(plainroot_net_header_v1), "Authorization", authorization.bytes.data()},
        {sizeof(plainroot_net_header_v1), "User-Agent", "Plainroot"},
        {sizeof(plainroot_net_header_v1), "Accept", "application/vnd.github+json"},
        {sizeof(plainroot_net_header_v1), "X-GitHub-Api-Version", "2026-03-10"},
    };
    const bool openai_request = route->provider == PLAINROOT_AUTH_OPENAI_API_KEY;
    plainroot_net_request_options_v1 request{};
    request.struct_size = sizeof(request);
    request.method = route->method;
    request.url = route->url;
    request.headers = openai_request ? openai : github;
    request.header_count = openai_request ? std::size(openai) : std::size(github);
    request.body = options->body;
    request.body_size = options->body_size;
    request.redirect_policy = PLAINROOT_NET_REDIRECT_NONE;
    request.response_mode = route->response_mode;
    request.maximum_response_bytes = route->response_limit;
    request.total_timeout_ms = route->timeout_ms;
    if (plainroot_net_client_submit_v1(client.get(), &request, &request_id) != PLAINROOT_NET_OK)
      return PLAINROOT_AUTH_NETWORK_ERROR;
  }

  Delivery delivery{callback, user_data};
  pollfd ready{plainroot_net_client_notification_fd_v1(client.get()), POLLIN, 0};
  while (!delivery.done) {
    if (plainroot::auth::operation_canceled(operation)) {
      (void)plainroot_net_client_cancel_v1(client.get(), request_id);
      return PLAINROOT_AUTH_CANCELLED;
    }
    const auto polled = poll(&ready, 1, 35);
    if (polled < 0 && errno == EINTR) continue;
    if (polled < 0 || (ready.revents & (POLLERR | POLLHUP | POLLNVAL)))
      return PLAINROOT_AUTH_NETWORK_ERROR;
    if (polled > 0) {
      size_t dispatched = 0;
      if (plainroot_net_client_dispatch_v1(client.get(), 24, dispatch, &delivery, &dispatched) !=
          PLAINROOT_NET_OK)
        return PLAINROOT_AUTH_NETWORK_ERROR;
    }
  }
  return delivery.result;
}

extern "C" plainroot_auth_result_v1 plainroot_auth_provider_request_v1(
    const plainroot_auth_profile* profile, const plainroot_auth_provider_request_options_v1* options,
    plainroot_auth_provider_event_fn_v1 callback, void* user_data, plainroot_auth_operation* operation) {
  if (profile == nullptr) return PLAINROOT_AUTH_INVALID_ARGUMENT;
  const bool oauth = profile->provider == PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE;
  const uint32_t routing_provider = oauth
      ? static_cast<uint32_t>(PLAINROOT_AUTH_GITHUB_PAT) : profile->provider;
  if (checked_route(routing_provider, options, callback) == nullptr)
    return PLAINROOT_AUTH_INVALID_ARGUMENT;

  plainroot::auth::Secret credential;
  const auto access = oauth
      ? plainroot::auth::github_oauth_access(*profile, operation, credential)
      : plainroot::auth::read_profile_secret(profile, operation, credential);
  if (access != PLAINROOT_AUTH_OK) return access;
  OAuthDelivery delivery{profile, callback, user_data};
  return plainroot::auth::request_with_credential(
      routing_provider, options, oauth ? dispatch_oauth : callback,
      oauth ? &delivery : user_data, operation, std::move(credential));
}

extern "C" plainroot_auth_result_v1 plainroot_auth_github_git_config_v1(
    const plainroot_auth_profile* profile, plainroot_auth_operation* operation, int* out_fd) {
  if (out_fd == nullptr) return PLAINROOT_AUTH_INVALID_ARGUMENT;
  *out_fd = -1;
  if (profile == nullptr || profile->provider != PLAINROOT_AUTH_GITHUB_PAT)
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  plainroot::auth::Secret credential;
  const auto access = plainroot::auth::read_profile_secret(profile, operation, credential);
  if (access != PLAINROOT_AUTH_OK) return access;
  if (plainroot::auth::operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;

  constexpr std::string_view username = "x-access-token:";
  std::array<char, username.size() + 1024> userpass{};
  const auto token = plainroot::auth::secret_bytes(credential);
  if (!plainroot::auth::valid_credential(token)) return PLAINROOT_AUTH_INVALID_ARGUMENT;
  std::ranges::copy(username, userpass.begin());
  std::ranges::copy(token, userpass.begin() + username.size());
  const auto used = username.size() + token.size();
  credential.reset();
  char* encoded = g_base64_encode(reinterpret_cast<const guchar*>(userpass.data()), used);
  explicit_bzero(userpass.data(), userpass.size());
  const std::string_view encoded_value(encoded);

  const int fd = memfd_create("plainroot-auth-github", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  const bool prepared = fd >= 0 && fchmod(fd, 0600) == 0 &&
      write_all(fd, "[http \"https://github.com/\"]\n\textraHeader = Authorization: Basic ") &&
      write_all(fd, encoded_value) && write_all(fd, "\n") &&
      lseek(fd, 0, SEEK_SET) == 0 &&
      fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0;
  explicit_bzero(encoded, encoded_value.size());
  g_free(encoded);
  if (!prepared) {
    if (fd >= 0) close(fd);
    return PLAINROOT_AUTH_SYSTEM_ERROR;
  }
  *out_fd = fd;
  return PLAINROOT_AUTH_OK;
}
