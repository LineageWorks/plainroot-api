#ifndef PLAINROOT_AUTH_AUTH_H
#define PLAINROOT_AUTH_AUTH_H

#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define PLAINROOT_AUTH_API __attribute__((visibility("default")))
#else
#define PLAINROOT_AUTH_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct plainroot_auth_profile plainroot_auth_profile;
typedef struct plainroot_auth_operation plainroot_auth_operation;

typedef enum plainroot_auth_result_v1 {
  PLAINROOT_AUTH_OK = 0,
  PLAINROOT_AUTH_INVALID_ARGUMENT = 1,
  PLAINROOT_AUTH_OUT_OF_MEMORY = 2,
  PLAINROOT_AUTH_MISSING = 3,
  PLAINROOT_AUTH_LOCKED = 4,
  PLAINROOT_AUTH_STORE_UNAVAILABLE = 5,
  PLAINROOT_AUTH_CANCELLED = 6,
  PLAINROOT_AUTH_AMBIGUOUS = 7,
  PLAINROOT_AUTH_OUTCOME_UNKNOWN = 8,
  PLAINROOT_AUTH_NETWORK_ERROR = 9,
  PLAINROOT_AUTH_RESPONSE_TOO_LARGE = 10,
  PLAINROOT_AUTH_SYSTEM_ERROR = 11,
  PLAINROOT_AUTH_AUTHORIZATION_PENDING = 12,
  PLAINROOT_AUTH_AUTHORIZATION_EXPIRED = 13,
  PLAINROOT_AUTH_AUTHORIZATION_DENIED = 14,
  PLAINROOT_AUTH_PROVIDER_ERROR = 15,
  PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED = 16,
  PLAINROOT_AUTH_PROFILE_BUSY = 17,
  PLAINROOT_AUTH_ACCOUNT_MISMATCH = 18,
} plainroot_auth_result_v1;

typedef enum plainroot_auth_provider_v1 {
  PLAINROOT_AUTH_OPENAI_API_KEY = 1,
  PLAINROOT_AUTH_GITHUB_PAT = 2,
  PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE = 3,
} plainroot_auth_provider_v1;

/* Open a local profile reference without keyring I/O. The name is copied
 * and must contain 1–64 ASCII letters, digits, dots, underscores or hyphens.
 * An existing IDE profile resolves its original keyring item in place.
 * A profile is immutable and can be reused from multiple threads. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_profile_open_v1(
    uint32_t provider, const char *name, size_t name_size,
    plainroot_auth_profile **out_profile);
PLAINROOT_AUTH_API void plainroot_auth_profile_destroy_v1(plainroot_auth_profile *profile);

/* Use a fresh operation for each call that needs cancellation. Cancel may run
 * from another thread. Destroy the handle after all users have returned. */
PLAINROOT_AUTH_API plainroot_auth_operation *plainroot_auth_operation_create_v1(void);
PLAINROOT_AUTH_API void plainroot_auth_operation_cancel_v1(plainroot_auth_operation *operation);
PLAINROOT_AUTH_API void plainroot_auth_operation_destroy_v1(plainroot_auth_operation *operation);

/* Keyring calls block and belong on a worker thread. A null operation
 * disables caller cancellation. Probe reports presence without reading the
 * value. Probe, set and remove do not request interactive unlock. A cancelled
 * or failed in-flight write may have taken effect (OUTCOME_UNKNOWN).
 * Use the device authorization API to save a GitHub OAuth profile. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_profile_probe_v1(
    const plainroot_auth_profile *profile, plainroot_auth_operation *operation);
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_profile_set_credential_v1(
    const plainroot_auth_profile *profile, const char *value, size_t value_size,
    plainroot_auth_operation *operation);
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_profile_remove_credential_v1(
    const plainroot_auth_profile *profile, plainroot_auth_operation *operation);

/* Explicitly request unlock of the matching item or the default collection
 * for a new item. This call may display the system keyring prompt. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_profile_unlock_v1(
    const plainroot_auth_profile *profile, plainroot_auth_operation *operation);

#ifdef __cplusplus
}
#endif

#endif
