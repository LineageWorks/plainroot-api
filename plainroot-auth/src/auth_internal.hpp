#pragma once

#include <plainroot/auth/auth.h>

#include <libsecret/secret.h>

#include <memory>
#include <string>
#include <string_view>

struct plainroot_auth_profile {
  uint32_t provider;
  std::string name;
};

struct plainroot_auth_operation {
  GCancellable* cancel;
  bool allow_keyring_prompts;
};

namespace plainroot::auth {

struct SecretDeleter {
  void operator()(SecretValue* value) const { secret_value_unref(value); }
};
using Secret = std::unique_ptr<SecretValue, SecretDeleter>;

bool valid_credential(std::string_view value);
std::string_view secret_bytes(const Secret& value);
plainroot_auth_result_v1 read_profile_secret(const plainroot_auth_profile* profile,
                                             plainroot_auth_operation* operation,
                                             Secret& value);
plainroot_auth_result_v1 write_profile_secret(const plainroot_auth_profile* profile,
                                              const Secret& value,
                                              plainroot_auth_operation* operation);
bool operation_canceled(const plainroot_auth_operation* operation);
}  // namespace plainroot::auth
