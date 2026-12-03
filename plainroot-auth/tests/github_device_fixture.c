#include <plainroot/net/net.h>

#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

struct plainroot_net_client {
  int fd;
  const char *response;
  uint32_t status;
};

static unsigned poll_count;
static _Atomic unsigned refresh_count;

plainroot_net_result_v1 plainroot_net_client_create_v1(
    const plainroot_net_client_options_v1 *options, plainroot_net_client **out) {
  (void)options;
  *out = calloc(1, sizeof(**out));
  if (*out == NULL) return PLAINROOT_NET_OUT_OF_MEMORY;
  (*out)->fd = eventfd(1, EFD_CLOEXEC);
  if ((*out)->fd >= 0) return PLAINROOT_NET_OK;
  free(*out);
  *out = NULL;
  return PLAINROOT_NET_INTERNAL_ERROR;
}

plainroot_net_result_v1 plainroot_net_client_release_v1(plainroot_net_client *client) {
  close(client->fd);
  free(client);
  return PLAINROOT_NET_OK;
}

int plainroot_net_client_notification_fd_v1(const plainroot_net_client *client) {
  return client->fd;
}

static int has_header(const plainroot_net_request_options_v1 *options, const char *name,
                      const char *value) {
  for (size_t i = 0; i < options->header_count; i++) {
    if (strcmp(options->headers[i].name, name) == 0 &&
        strcmp(options->headers[i].value, value) == 0)
      return 1;
  }
  return 0;
}

plainroot_net_result_v1 plainroot_net_client_submit_v1(
    plainroot_net_client *client, const plainroot_net_request_options_v1 *options, uint64_t *id) {
  if (options->redirect_policy != PLAINROOT_NET_REDIRECT_NONE)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  const char *scenario = getenv("PLAINROOT_AUTH_DEVICE_SCENARIO");
  if (!scenario) return PLAINROOT_NET_INVALID_ARGUMENT;
  client->status = 200;
  if (strcmp(options->url, "https://github.com/login/device/code") == 0) {
    const char form[] = "client_id=fixture-app&scope=offline_access";
    if (strcmp(options->method, "POST") != 0 || options->body_size != sizeof(form) - 1 ||
        memcmp(options->body, form, sizeof(form) - 1) != 0)
      return PLAINROOT_NET_INVALID_ARGUMENT;
    if (strcmp(scenario, "bad-url") == 0) {
      client->response = "{\"device_code\":\"1234567890123456789012345678901234567890\","
          "\"user_code\":\"ABCD-1234\",\"expires_in\":900,\"interval\":1,"
          "\"verification_uri\":\"https://example.invalid/device\"}";
    } else {
      client->response = "{\"device_code\":\"1234567890123456789012345678901234567890\","
          "\"user_code\":\"ABCD-1234\",\"expires_in\":900,\"interval\":1,"
          "\"verification_uri\":\"https://github.com/login/device\"}";
    }
  } else if (strcmp(options->url, "https://github.com/login/oauth/access_token") == 0) {
    const char refresh_form[] = "client_id=fixture-app&grant_type=refresh_token&refresh_token=";
    const size_t prefix_size = sizeof(refresh_form) - 1;
    if (options->body_size > prefix_size && memcmp(options->body, refresh_form, prefix_size) == 0) {
      const char *token = (const char *)options->body + prefix_size;
      const size_t length = options->body_size - prefix_size;
      if (strcmp(scenario, "no-refresh") == 0 ||
          (strcmp(scenario, "refresh-once") == 0 && ++refresh_count != 1))
        return PLAINROOT_NET_INVALID_ARGUMENT;
      if (length == 12 && memcmp(token, "refresh-zero", 12) == 0) {
        client->response = "{\"access_token\":\"test-access\",\"refresh_token\":\"refresh-next\","
            "\"expires_in\":28800,\"refresh_token_expires_in\":15897600,\"token_type\":\"bearer\"}";
      } else if (length == 12 && memcmp(token, "refresh-next", 12) == 0) {
        client->response = "{\"access_token\":\"test-access\",\"refresh_token\":\"refresh-last\","
            "\"expires_in\":28800,\"refresh_token_expires_in\":15897600,\"token_type\":\"bearer\"}";
      } else {
        return PLAINROOT_NET_INVALID_ARGUMENT;
      }
      *id = 1;
      return PLAINROOT_NET_OK;
    }
    const char form[] = "client_id=fixture-app&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3A"
                        "device_code&device_code=1234567890123456789012345678901234567890";
    if (strcmp(options->method, "POST") != 0 || options->body_size != sizeof(form) - 1 ||
        memcmp(options->body, form, sizeof(form) - 1) != 0)
      return PLAINROOT_NET_INVALID_ARGUMENT;
    poll_count++;
    if (strcmp(scenario, "slow") == 0) {
      client->status = 400;
      client->response = "{\"error\":\"slow_down\",\"interval\":8}";
    } else if (strcmp(scenario, "denied") == 0) {
      client->status = 400;
      client->response = "{\"error\":\"access_denied\"}";
    } else if (poll_count == 1) {
      client->status = 400;
      client->response = "{\"error\":\"authorization_pending\"}";
    } else {
      client->response = "{\"access_token\":\"test-access\",\"refresh_token\":\"refresh-zero\","
                         "\"token_type\":\"bearer\",\"expires_in\":28800,\"refresh_token_expires_in\":15897600}";
    }
  } else if (strcmp(options->url, "https://api.github.com/user") == 0) {
    if (strcmp(options->method, "GET") != 0 ||
        !has_header(options, "Authorization", "Bearer test-access"))
      return PLAINROOT_NET_INVALID_ARGUMENT;
    client->response = strcmp(scenario, "wrong-account") == 0
        ? "{\"login\":\"other-fixture\",\"id\":99999}"
        : "{\"login\":\"github-fixture\",\"id\":12345}";
  } else if (strcmp(options->url, "https://api.github.com/user/repos?sort=updated&per_page=30") == 0) {
    if (strcmp(options->method, "GET") != 0 ||
        !has_header(options, "Authorization", "Bearer test-access"))
      return PLAINROOT_NET_INVALID_ARGUMENT;
    client->response = "[]";
  } else {
    return PLAINROOT_NET_INVALID_ARGUMENT;
  }
  *id = 1;
  return PLAINROOT_NET_OK;
}

plainroot_net_result_v1 plainroot_net_client_dispatch_v1(
    plainroot_net_client *client, size_t maximum, plainroot_net_event_fn_v1 callback,
    void *user_data, size_t *dispatched) {
  (void)maximum;
  plainroot_net_event_v1 event = {0};
  event.struct_size = sizeof(event);
  event.kind = PLAINROOT_NET_EVENT_COMPLETE;
  event.request_id = 1;
  event.http_status = client->status;
  event.data = (const uint8_t *)client->response;
  event.data_size = strlen(client->response);
  if (dispatched == NULL) return PLAINROOT_NET_INVALID_ARGUMENT;
  *dispatched = 1;
  (void)callback(&event, user_data);
  return PLAINROOT_NET_OK;
}
