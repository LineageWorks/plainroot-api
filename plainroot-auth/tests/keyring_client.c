#define _GNU_SOURCE
#include <plainroot/auth/provider.h>

#include <fcntl.h>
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

int main(int argc, char **argv) {
  if (argc < 4) return EXIT_FAILURE;
  const uint32_t provider = strcmp(argv[1], "oauth") == 0 ? PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE
      : strcmp(argv[1], "github") == 0 ? PLAINROOT_AUTH_GITHUB_PAT : PLAINROOT_AUTH_OPENAI_API_KEY;
  plainroot_auth_profile *profile = NULL;
  plainroot_auth_result_v1 result =
      plainroot_auth_profile_open_v1(provider, argv[2], strlen(argv[2]), &profile);
  if (result != PLAINROOT_AUTH_OK) return EXIT_FAILURE;
  if (strcmp(argv[3], "repos") == 0 || strcmp(argv[3], "repos-twice") == 0) {
    const plainroot_auth_provider_request_options_v1 request = {
        sizeof(request), PLAINROOT_AUTH_GITHUB_RECENT_REPOSITORIES, NULL, 0};
    int received = 0;
    result = plainroot_auth_provider_request_v1(profile, &request, repository_result, &received, NULL);
    if (result == PLAINROOT_AUTH_OK && !received) {
      plainroot_auth_profile_destroy_v1(profile);
      return EXIT_FAILURE;
    }
    if (result == PLAINROOT_AUTH_OK && strcmp(argv[3], "repos-twice") == 0) {
      received = 0;
      result = plainroot_auth_provider_request_v1(profile, &request, repository_result, &received, NULL);
      if (result == PLAINROOT_AUTH_OK && !received) {
        plainroot_auth_profile_destroy_v1(profile);
        return EXIT_FAILURE;
      }
    }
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
  } else if (strcmp(argv[3], "remove") == 0) {
    result = plainroot_auth_profile_remove_credential_v1(profile, NULL);
  } else if (argc == 5 && strcmp(argv[3], "save") == 0) {
    result = plainroot_auth_profile_set_credential_v1(profile, argv[4], strlen(argv[4]), NULL);
  } else {
    plainroot_auth_profile_destroy_v1(profile);
    return EXIT_FAILURE;
  }
  plainroot_auth_profile_destroy_v1(profile);
  printf("%u\n", (unsigned)result);
  return EXIT_SUCCESS;
}
