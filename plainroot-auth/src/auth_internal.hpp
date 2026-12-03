#pragma once

#include <plainroot/auth/auth.h>

#include <libsecret/secret.h>

#include <memory>
#include <string>
#include <string_view>

struct plainroot_auth_profile {
  const char* provider_attribute;
  std::string name;
};

struct plainroot_auth_operation {
  GCancellable* cancel;
};

namespace plainroot::auth {

struct SecretDeleter {
  void operator()(SecretValue* value) const { secret_value_unref(value); }
};
using Secret = std::unique_ptr<SecretValue, SecretDeleter>;

bool valid_credential(std::string_view value);
}  // namespace plainroot::auth
