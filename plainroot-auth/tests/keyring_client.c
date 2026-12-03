#include <plainroot/auth/auth.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
  if (argc < 4) return EXIT_FAILURE;
  const uint32_t provider = strcmp(argv[1], "github") == 0
      ? PLAINROOT_AUTH_GITHUB_PAT : PLAINROOT_AUTH_OPENAI_API_KEY;
  plainroot_auth_profile *profile = NULL;
  plainroot_auth_result_v1 result =
      plainroot_auth_profile_open_v1(provider, argv[2], strlen(argv[2]), &profile);
  if (result != PLAINROOT_AUTH_OK) return EXIT_FAILURE;
  if (strcmp(argv[3], "probe") == 0) {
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
