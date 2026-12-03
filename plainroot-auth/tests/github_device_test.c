#define _POSIX_C_SOURCE 200809L
#include <plainroot/auth/github_device.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(condition) do {                                              \
  if (!(condition)) {                                                      \
    fprintf(stderr, "Device authorization check failed at line %d\n", __LINE__); \
    return EXIT_FAILURE;                                                   \
  }                                                                        \
} while (0)

static int on_repositories(const plainroot_auth_provider_event_v1 *event, void *data) {
  if (event->kind == PLAINROOT_AUTH_PROVIDER_COMPLETE &&
      event->http_status == 200 && event->data_size == 2 && memcmp(event->data, "[]", 2) == 0)
    *(int *)data = 1;
  return 1;
}

int main(void) {
  const char *scenario = getenv("PLAINROOT_AUTH_DEVICE_SCENARIO");
  CHECK(scenario != NULL);
  plainroot_auth_github_device *session = NULL;
  CHECK(plainroot_auth_github_device_begin_v1("bad&id", 6, NULL, &session)
        == PLAINROOT_AUTH_INVALID_ARGUMENT);
  CHECK(session == NULL);
  plainroot_auth_operation *worker = plainroot_auth_operation_create_v1();
  CHECK(worker != NULL);
  plainroot_auth_operation_cancel_v1(worker);
  CHECK(plainroot_auth_github_device_begin_v1("fixture-app", 11, worker, &session)
        == PLAINROOT_AUTH_CANCELLED);
  plainroot_auth_operation_destroy_v1(worker);

  const plainroot_auth_result_v1 result =
      plainroot_auth_github_device_begin_v1("fixture-app", 11, NULL, &session);
  if (strcmp(scenario, "bad-url") == 0) {
    CHECK(result == PLAINROOT_AUTH_PROVIDER_ERROR && session == NULL);
    return EXIT_SUCCESS;
  }
  CHECK(result == PLAINROOT_AUTH_OK && session != NULL);
  plainroot_auth_github_device_view_v1 view = {.struct_size = sizeof(view)};
  CHECK(plainroot_auth_github_device_get_view_v1(session, &view) == PLAINROOT_AUTH_OK);
  CHECK(strcmp(view.user_code, "ABCD-1234") == 0 && view.poll_after_seconds == 1);
  CHECK(strcmp(view.verification_url, "https://github.com/login/device") == 0);
  CHECK(plainroot_auth_github_device_poll_v1(session, NULL) == PLAINROOT_AUTH_AUTHORIZATION_PENDING);
  const struct timespec interval = {.tv_sec = 1, .tv_nsec = 20000000};
  nanosleep(&interval, NULL);
  const plainroot_auth_result_v1 polled = plainroot_auth_github_device_poll_v1(session, NULL);

  if (strcmp(scenario, "denied") == 0) {
    CHECK(polled == PLAINROOT_AUTH_AUTHORIZATION_DENIED);
    CHECK(plainroot_auth_github_device_poll_v1(session, NULL) == polled);
  } else if (strcmp(scenario, "expired") == 0) {
    CHECK(polled == PLAINROOT_AUTH_AUTHORIZATION_EXPIRED);
    CHECK(plainroot_auth_github_device_poll_v1(session, NULL) == polled);
    CHECK(plainroot_auth_github_device_get_view_v1(session, &view) == PLAINROOT_AUTH_OK);
    CHECK(view.valid_for_seconds == 0 && view.user_code[0] == '\0');
  } else if (strcmp(scenario, "slow") == 0) {
    CHECK(polled == PLAINROOT_AUTH_AUTHORIZATION_PENDING);
    CHECK(plainroot_auth_github_device_get_view_v1(session, &view) == PLAINROOT_AUTH_OK);
    CHECK(view.poll_after_seconds >= 7);
  } else {
    CHECK(polled == PLAINROOT_AUTH_AUTHORIZATION_PENDING);
    nanosleep(&interval, NULL);
    CHECK(plainroot_auth_github_device_poll_v1(session, NULL) == PLAINROOT_AUTH_OK);
    CHECK(plainroot_auth_github_device_get_view_v1(session, &view) == PLAINROOT_AUTH_OK);
    CHECK(view.user_code[0] == '\0' && view.github_account_id == 12345);
    CHECK(strcmp(view.login, "github-fixture") == 0 && view.valid_for_seconds > 0);
    const plainroot_auth_provider_request_options_v1 request = {
        sizeof(request), PLAINROOT_AUTH_GITHUB_RECENT_REPOSITORIES, NULL, 0};
    int received = 0;
    CHECK(plainroot_auth_github_device_request_v1(
        session, &request, on_repositories, &received, NULL) == PLAINROOT_AUTH_OK);
    CHECK(received);
  }
  plainroot_auth_github_device_destroy_v1(session);
  return EXIT_SUCCESS;
}
