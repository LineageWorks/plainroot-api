#include <plainroot/auth/auth.h>

#include <stdlib.h>

int main(void) {
  plainroot_auth_profile *profile = NULL;
  if (plainroot_auth_profile_open_v1(0, "local", 5, &profile) != PLAINROOT_AUTH_INVALID_ARGUMENT ||
      profile != NULL ||
      plainroot_auth_profile_open_v1(PLAINROOT_AUTH_GITHUB_PAT, "a/b", 3, &profile) !=
          PLAINROOT_AUTH_INVALID_ARGUMENT ||
      plainroot_auth_profile_open_v1(PLAINROOT_AUTH_GITHUB_PAT, "local", 5, &profile) !=
          PLAINROOT_AUTH_OK)
    return EXIT_FAILURE;

  plainroot_auth_operation *operation = plainroot_auth_operation_create_v1();
  if (operation == NULL) {
    plainroot_auth_profile_destroy_v1(profile);
    return EXIT_FAILURE;
  }
  plainroot_auth_operation_cancel_v1(operation);
  int pass = plainroot_auth_profile_probe_v1(profile, operation) == PLAINROOT_AUTH_CANCELLED &&
      plainroot_auth_profile_set_credential_v1(profile, "a\nb", 3, operation) == PLAINROOT_AUTH_INVALID_ARGUMENT &&
      plainroot_auth_profile_set_credential_v1(profile, "key", 3, operation) == PLAINROOT_AUTH_CANCELLED &&
      plainroot_auth_profile_remove_credential_v1(profile, operation) == PLAINROOT_AUTH_CANCELLED;
  plainroot_auth_operation_destroy_v1(operation);
  operation = plainroot_auth_operation_create_interactive_v1();
  if (operation != NULL) {
    plainroot_auth_operation_cancel_v1(operation);
    pass = pass &&
        plainroot_auth_profile_set_credential_v1(profile, "key", 3, operation) == PLAINROOT_AUTH_CANCELLED &&
        plainroot_auth_profile_remove_credential_v1(profile, operation) == PLAINROOT_AUTH_CANCELLED;
  } else {
    pass = 0;
  }
  plainroot_auth_operation_destroy_v1(operation);
  plainroot_auth_profile_destroy_v1(profile);
  return pass ? EXIT_SUCCESS : EXIT_FAILURE;
}
