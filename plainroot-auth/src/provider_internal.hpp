#pragma once

#include "auth_internal.hpp"

#include <plainroot/auth/provider.h>

namespace plainroot::auth {

plainroot_auth_result_v1 request_with_credential(
    uint32_t provider, const plainroot_auth_provider_request_options_v1* options,
    plainroot_auth_provider_event_fn_v1 callback, void* user_data,
    plainroot_auth_operation* operation, Secret credential);

plainroot_auth_result_v1 github_oauth_access(const plainroot_auth_profile& profile,
                                            plainroot_auth_operation* operation, Secret& access);

}  // namespace plainroot::auth
