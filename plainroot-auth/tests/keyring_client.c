#define _GNU_SOURCE
#include <plainroot/auth/provider.h>

#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int repository_result(const plainroot_auth_provider_event_v1 *event, void *data) {
  if (event->kind == PLAINROOT_AUTH_PROVIDER_COMPLETE && event->http_status == 200 &&
      event->data_size == 2 && memcmp(event->data, "[]", 2) == 0)
    *(int *)data = 1;
  return 1;
}

static plainroot_auth_result_v1 request_repositories(
    plainroot_auth_profile *profile, plainroot_auth_operation *operation) {
  const plainroot_auth_provider_request_options_v1 request = {
      sizeof(request), PLAINROOT_AUTH_GITHUB_RECENT_REPOSITORIES, NULL, 0};
  int received = 0;
  const plainroot_auth_result_v1 result = plainroot_auth_provider_request_v1(
      profile, &request, repository_result, &received, operation);
  return result == PLAINROOT_AUTH_OK && !received ? PLAINROOT_AUTH_SYSTEM_ERROR : result;
}

struct legacy_response {
  uint32_t expected_status;
  unsigned events;
};

static int receive_legacy_response(const plainroot_auth_provider_event_v1 *event, void *data) {
  struct legacy_response *response = data;
  if (event->http_status != response->expected_status) return 0;
  if (event->kind == PLAINROOT_AUTH_PROVIDER_HEADERS && event->event_stream)
    response->events |= 1;
  if (event->kind == PLAINROOT_AUTH_PROVIDER_DATA && event->data_size > 0)
    response->events |= 2;
  if (event->kind == PLAINROOT_AUTH_PROVIDER_COMPLETE)
    response->events |= 4;
  return 1;
}

static plainroot_auth_result_v1 request_legacy(
    plainroot_auth_profile *profile, uint32_t provider, uint32_t status) {
  static const char body[] = "{\"model\":\"fixture-model\",\"input\":\"fixture\"}";
  const int openai = provider == PLAINROOT_AUTH_OPENAI_API_KEY;
  const plainroot_auth_provider_request_options_v1 request = {
      sizeof(request), openai ? PLAINROOT_AUTH_OPENAI_RESPONSES : PLAINROOT_AUTH_GITHUB_ACCOUNT,
      openai ? body : NULL, openai ? sizeof(body) - 1 : 0};
  struct legacy_response response = {status, 0};
  const plainroot_auth_result_v1 result = plainroot_auth_provider_request_v1(
      profile, &request, receive_legacy_response, &response, NULL);
  if (result == PLAINROOT_AUTH_OK && response.events != (openai ? 7u : 4u))
    return PLAINROOT_AUTH_SYSTEM_ERROR;
  return result;
}

struct parallel_request {
  plainroot_auth_profile *profile;
  pthread_barrier_t *barrier;
  plainroot_auth_result_v1 result;
};

static void *request_parallel(void *data) {
  struct parallel_request *request = data;
  pthread_barrier_wait(request->barrier);
  request->result = request_repositories(request->profile, NULL);
  return NULL;
}

static void *cancel_waiter(void *data) {
  const struct timespec delay = {.tv_nsec = 100000000};
  nanosleep(&delay, NULL);
  plainroot_auth_operation_cancel_v1(data);
  return NULL;
}

static void *cancel_owner(void *data) {
  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGUSR1);
  int signaled = 0;
  if (sigwait(&signals, &signaled) == 0)
    plainroot_auth_operation_cancel_v1(data);
  return NULL;
}

int main(int argc, char **argv) {
  if (argc < 4) return EXIT_FAILURE;
  const uint32_t provider = strcmp(argv[1], "oauth") == 0 ? PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE
      : strcmp(argv[1], "github") == 0 ? PLAINROOT_AUTH_GITHUB_PAT : PLAINROOT_AUTH_OPENAI_API_KEY;
  plainroot_auth_profile *profile = NULL;
  plainroot_auth_result_v1 result =
      plainroot_auth_profile_open_v1(provider, argv[2], strlen(argv[2]), &profile);
  if (result != PLAINROOT_AUTH_OK) return EXIT_FAILURE;
  if (strcmp(argv[3], "legacy") == 0 || strcmp(argv[3], "legacy-denied") == 0) {
    result = request_legacy(profile, provider, strcmp(argv[3], "legacy-denied") == 0 ? 403 : 200);
  } else if (strcmp(argv[3], "view") == 0) {
    plainroot_auth_profile_view_v1 view = {.struct_size = sizeof(view)};
    result = plainroot_auth_profile_get_view_v1(profile, NULL, &view);
    const char *origin = provider == PLAINROOT_AUTH_OPENAI_API_KEY
        ? "https://api.openai.com" : "https://api.github.com";
    if (strcmp(view.name, argv[2]) != 0 || strcmp(view.resource_origin, origin) != 0 ||
        view.provider != provider ||
        ((view.capabilities & PLAINROOT_AUTH_CAPABILITY_REFRESH) != 0) !=
            (provider == PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE) ||
        ((view.capabilities & PLAINROOT_AUTH_CAPABILITY_GITHUB_GIT_CONFIG) != 0) !=
            (provider == PLAINROOT_AUTH_GITHUB_PAT) ||
        (provider == PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE &&
         (result == PLAINROOT_AUTH_OK || result == PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED) &&
         (view.verified_account_id != 12345 || view.refresh_expires_unix_seconds <= 0))) {
      plainroot_auth_profile_destroy_v1(profile);
      return EXIT_FAILURE;
    }
  } else if (strcmp(argv[3], "repos") == 0) {
    result = request_repositories(profile, NULL);
  } else if (strcmp(argv[3], "repos-parallel") == 0) {
    pthread_barrier_t barrier;
    if (pthread_barrier_init(&barrier, NULL, 2) != 0) return EXIT_FAILURE;
    struct parallel_request first = {profile, &barrier, PLAINROOT_AUTH_SYSTEM_ERROR};
    struct parallel_request second = first;
    pthread_t worker;
    if (pthread_create(&worker, NULL, request_parallel, &first) != 0) return EXIT_FAILURE;
    request_parallel(&second);
    pthread_join(worker, NULL);
    pthread_barrier_destroy(&barrier);
    result = first.result == PLAINROOT_AUTH_OK ? second.result : first.result;
  } else if (strcmp(argv[3], "repos-cancel") == 0) {
    plainroot_auth_operation *operation = plainroot_auth_operation_create_v1();
    pthread_t worker;
    if (!operation || pthread_create(&worker, NULL, cancel_waiter, operation) != 0)
      return EXIT_FAILURE;
    result = request_repositories(profile, operation);
    pthread_join(worker, NULL);
    plainroot_auth_operation_destroy_v1(operation);
  } else if (strcmp(argv[3], "repos-cancel-owner") == 0) {
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGUSR1);
    if (pthread_sigmask(SIG_BLOCK, &signals, NULL) != 0) return EXIT_FAILURE;
    plainroot_auth_operation *operation = plainroot_auth_operation_create_v1();
    pthread_t worker;
    if (!operation || pthread_create(&worker, NULL, cancel_owner, operation) != 0)
      return EXIT_FAILURE;
    result = request_repositories(profile, operation);
    pthread_join(worker, NULL);
    plainroot_auth_operation_destroy_v1(operation);
  } else if (strcmp(argv[3], "git-config") == 0) {
    int fd = -1;
    result = plainroot_auth_github_git_config_v1(profile, NULL, &fd);
    if (result == PLAINROOT_AUTH_OK) {
      const char expected[] =
          "[http \"https://github.com/\"]\n\textraHeader = Authorization: Basic "
          "eC1hY2Nlc3MtdG9rZW46bGVnYWN5LWdpdGh1Yg==\n";
      char buffer[sizeof(expected)] = {0};
      const int seals = fcntl(fd, F_GET_SEALS);
      const int flags = fcntl(fd, F_GETFD);
      const ssize_t count = read(fd, buffer, sizeof(buffer));
      close(fd);
      if (count != sizeof(expected) - 1 || memcmp(buffer, expected, sizeof(expected)) != 0 ||
          seals < 0 || (seals & (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK)) !=
              (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK) ||
          flags < 0 || (flags & FD_CLOEXEC) == 0) {
        plainroot_auth_profile_destroy_v1(profile);
        return EXIT_FAILURE;
      }
    }
  } else if (strcmp(argv[3], "probe") == 0) {
    result = plainroot_auth_profile_probe_v1(profile, NULL);
  } else if (strcmp(argv[3], "unlock") == 0) {
    result = plainroot_auth_profile_unlock_v1(profile, NULL);
  } else if (strcmp(argv[3], "remove") == 0 || strcmp(argv[3], "remove-interactive") == 0) {
    const int interactive = strcmp(argv[3], "remove-interactive") == 0;
    plainroot_auth_operation *operation = interactive ? plainroot_auth_operation_create_interactive_v1() : NULL;
    result = !interactive || operation ? plainroot_auth_profile_remove_credential_v1(profile, operation)
                                       : PLAINROOT_AUTH_OUT_OF_MEMORY;
    plainroot_auth_operation_destroy_v1(operation);
  } else if (argc == 5 && (strcmp(argv[3], "save") == 0 || strcmp(argv[3], "save-interactive") == 0)) {
    const int interactive = strcmp(argv[3], "save-interactive") == 0;
    plainroot_auth_operation *operation = interactive ? plainroot_auth_operation_create_interactive_v1() : NULL;
    result = !interactive || operation
        ? plainroot_auth_profile_set_credential_v1(profile, argv[4], strlen(argv[4]), operation)
        : PLAINROOT_AUTH_OUT_OF_MEMORY;
    plainroot_auth_operation_destroy_v1(operation);
  } else {
    plainroot_auth_profile_destroy_v1(profile);
    return EXIT_FAILURE;
  }
  plainroot_auth_profile_destroy_v1(profile);
  printf("%u\n", (unsigned)result);
  return EXIT_SUCCESS;
}
