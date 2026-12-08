/**
 * @file
 * @brief GitHub device authorization, polling, and credential retrieval for an account profile.
 *
 * Run the device authorization flow for a GitHub profile. Own the returned
 * authorization transaction until it completes, is cancelled, or is released.
 */

#ifndef PLAINROOT_AUTH_GITHUB_DEVICE_H
#define PLAINROOT_AUTH_GITHUB_DEVICE_H

#include <plainroot/auth/provider.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct plainroot_auth_github_device plainroot_auth_github_device;

typedef struct plainroot_auth_github_device_view_v1 {
  size_t struct_size;
  uint32_t valid_for_seconds;
  uint32_t poll_after_seconds;
  uint64_t github_account_id;
  char verification_url[64];
  char user_code[16];
  char login[81];
} plainroot_auth_github_device_view_v1;

/** Begin GitHub App device authorization with its public client ID. Worker
 * calls may block. The device handle owns the transaction and its secrets.
 * Except for cancelling a separate operation handle, calls on one device
 * handle must be serialized by its owner. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_github_device_begin_v1(
    const char *client_id, size_t client_id_size, plainroot_auth_operation *operation,
    plainroot_auth_github_device **out_device);

/** During sign-in presents the verification URL, user code and next poll delay.
 * After completion the view gives the verified GitHub account ID and login. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_github_device_get_view_v1(
    const plainroot_auth_github_device *device, plainroot_auth_github_device_view_v1 *out_view);

/** Poll once. Calling early returns AUTHORIZATION_PENDING without contacting
 * the provider. Use a fresh operation for cancellation of each worker call. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_github_device_poll_v1(
    plainroot_auth_github_device *device, plainroot_auth_operation *operation);

/** Use an authorized session for a typed GitHub operation until access expires.
 * Authorization material is retained only by the device session. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_github_device_request_v1(
    plainroot_auth_github_device *device,
    const plainroot_auth_provider_request_options_v1 *options,
    plainroot_auth_provider_event_fn_v1 callback, void *user_data,
    plainroot_auth_operation *operation);

/** Bind the confirmed GitHub account and its refresh grant to an OAuth
 * profile. This call may run only after a successful poll. The caller owns
 * the explicit save decision and can unlock the keyring before retrying. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_github_device_save_v1(
    plainroot_auth_github_device *device, const plainroot_auth_profile *profile,
    plainroot_auth_operation *operation);

PLAINROOT_AUTH_API void plainroot_auth_github_device_destroy_v1(
    plainroot_auth_github_device *device);

#ifdef __cplusplus
}
#endif

#endif
