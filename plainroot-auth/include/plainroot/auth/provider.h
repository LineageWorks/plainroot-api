/**
 * @file
 * @brief Provider descriptors and the authentication callback contract used by an Auth context.
 *
 * Provider callbacks form the interface between the Auth context and a
 * provider implementation. Consult the callback definitions for argument
 * lifetimes and release requirements.
 */

#ifndef PLAINROOT_AUTH_PROVIDER_H
#define PLAINROOT_AUTH_PROVIDER_H

#include <plainroot/auth/auth.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum plainroot_auth_provider_action_v1 {
  PLAINROOT_AUTH_OPENAI_RESPONSES = 1,
  PLAINROOT_AUTH_GITHUB_ACCOUNT = 2,
  PLAINROOT_AUTH_GITHUB_RECENT_REPOSITORIES = 3,
} plainroot_auth_provider_action_v1;

typedef struct plainroot_auth_provider_request_options_v1 {
  size_t struct_size;
  uint32_t action;
  /** Serialized JSON for OpenAI Responses. GitHub account has an empty body. */
  const void *body;
  size_t body_size;
} plainroot_auth_provider_request_options_v1;

typedef enum plainroot_auth_provider_event_kind_v1 {
  PLAINROOT_AUTH_PROVIDER_HEADERS = 1,
  PLAINROOT_AUTH_PROVIDER_DATA = 2,
  PLAINROOT_AUTH_PROVIDER_COMPLETE = 3,
} plainroot_auth_provider_event_kind_v1;

typedef struct plainroot_auth_provider_event_v1 {
  size_t struct_size;
  uint32_t kind;
  uint32_t http_status;
  uint32_t event_stream;
  const void *data;
  size_t data_size;
} plainroot_auth_provider_event_v1;

/** Runs on the request's worker thread. Event data is borrowed until the
 * callback returns. Returning zero stops delivery and cancels the transport. */
typedef int (*plainroot_auth_provider_event_fn_v1)(
    const plainroot_auth_provider_event_v1 *event, void *user_data);

/** Runs a bound provider operation. Authorization and its destination remain
 * inside the connector. The return value describes local/transport status
 * and HTTP status is delivered in events. No completion event is guaranteed
 * after cancellation or transport failure. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_provider_request_v1(
    const plainroot_auth_profile *profile,
    const plainroot_auth_provider_request_options_v1 *options,
    plainroot_auth_provider_event_fn_v1 callback, void *user_data,
    plainroot_auth_operation *operation);

/** Returns a sealed, close-on-exec Linux descriptor for a Git configuration
 * restricted to https://github.com/. The caller owns the descriptor and must
 * close it after the reviewed push. The caller retains responsibility for
 * verifying the destination and disabling redirects and credential helpers. */
PLAINROOT_AUTH_API plainroot_auth_result_v1 plainroot_auth_github_git_config_v1(
    const plainroot_auth_profile *profile, plainroot_auth_operation *operation,
    int *out_fd);

#ifdef __cplusplus
}
#endif

#endif
