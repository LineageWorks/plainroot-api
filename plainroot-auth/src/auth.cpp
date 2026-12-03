#include "oauth_store.hpp"

#include <algorithm>
#include <cstring>
#include <new>
#include <utility>

namespace {

constexpr size_t kMaxCredentialBytes = 1024;

constexpr SecretSchema kSchema{
    "org.plainroot.IDE.Credential", SECRET_SCHEMA_NONE,
    {{"provider", SECRET_SCHEMA_ATTRIBUTE_STRING},
     {"profile", SECRET_SCHEMA_ATTRIBUTE_STRING}},
    0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
};

constexpr SecretSchema kOAuthSchema{
    "org.plainroot.Auth.Credential", SECRET_SCHEMA_NONE,
    {{"provider", SECRET_SCHEMA_ATTRIBUTE_STRING},
     {"profile", SECRET_SCHEMA_ATTRIBUTE_STRING}},
    0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
};

const SecretSchema* schema_for(uint32_t provider) {
  return provider == PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE ? &kOAuthSchema : &kSchema;
}

template <typename T>
using Object = std::unique_ptr<T, decltype(&g_object_unref)>;

void free_objects(GList* items) {
  g_list_free_full(items, g_object_unref);
}

const char* provider_attribute(uint32_t provider) {
  switch (provider) {
    case PLAINROOT_AUTH_OPENAI_API_KEY: return "openai-api-key";
    case PLAINROOT_AUTH_GITHUB_PAT: return "github-personal-access-token";
    case PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE: return "github-oauth-device";
    default: return nullptr;
  }
}

struct Keyring {
  GCancellable* cancellable;
  GError* error = nullptr;
  Object<SecretService> service{nullptr, g_object_unref};
  std::unique_ptr<GHashTable, decltype(&g_hash_table_unref)> attributes{nullptr, g_hash_table_unref};
  std::unique_ptr<GList, decltype(&free_objects)> matches{nullptr, free_objects};

  explicit Keyring(plainroot_auth_operation* operation)
      : cancellable(operation != nullptr ? operation->cancel : nullptr) {}
  ~Keyring() { g_clear_error(&error); }

  plainroot_auth_result_v1 failure() const {
    if (g_cancellable_is_cancelled(cancellable) ||
        g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
      return PLAINROOT_AUTH_CANCELLED;
    if (g_error_matches(error, SECRET_ERROR, SECRET_ERROR_IS_LOCKED))
      return PLAINROOT_AUTH_LOCKED;
    if (g_error_matches(error, SECRET_ERROR, SECRET_ERROR_NO_SUCH_OBJECT))
      return PLAINROOT_AUTH_MISSING;
    return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  }

  plainroot_auth_result_v1 mutation_failure() const {
    const auto result = failure();
    return result == PLAINROOT_AUTH_CANCELLED || result == PLAINROOT_AUTH_STORE_UNAVAILABLE
        ? PLAINROOT_AUTH_OUTCOME_UNKNOWN : result;
  }

  plainroot_auth_result_v1 find(const plainroot_auth_profile* profile) {
    if (profile == nullptr) return PLAINROOT_AUTH_INVALID_ARGUMENT;
    if (g_cancellable_is_cancelled(cancellable)) return PLAINROOT_AUTH_CANCELLED;
    service.reset(secret_service_open_sync(SECRET_TYPE_SERVICE, nullptr,
                                          SECRET_SERVICE_NONE, cancellable, &error));
    if (!service) return failure();
    const auto* schema = schema_for(profile->provider);
    attributes.reset(secret_attributes_build(schema, "provider", provider_attribute(profile->provider),
                                              "profile", profile->name.c_str(), nullptr));
    matches.reset(secret_service_search_sync(service.get(), schema, attributes.get(),
                                             SECRET_SEARCH_ALL, cancellable, &error));
    if (error != nullptr) return failure();
    if (!matches) return PLAINROOT_AUTH_MISSING;
    if (matches->next != nullptr) return PLAINROOT_AUTH_AMBIGUOUS;
    return secret_item_get_locked(item()) ? PLAINROOT_AUTH_LOCKED : PLAINROOT_AUTH_OK;
  }

  SecretItem* item() const {
    return matches ? SECRET_ITEM(matches->data) : nullptr;
  }

  Object<SecretCollection> default_collection() {
    return {secret_collection_for_alias_sync(service.get(), SECRET_COLLECTION_DEFAULT,
                                             SECRET_COLLECTION_NONE, cancellable, &error),
            g_object_unref};
  }
};

bool valid_profile(std::string_view name) {
  return !name.empty() && name.size() <= 64 &&
      std::ranges::all_of(name, [](unsigned char c) {
        return g_ascii_isalnum(c) || c == '.' || c == '_' || c == '-';
      });
}

}  // namespace

namespace plainroot::auth {

bool valid_credential(std::string_view value) {
  return !value.empty() && value.size() <= kMaxCredentialBytes &&
      std::ranges::all_of(value, [](unsigned char c) { return c >= 0x21 && c <= 0x7e; });
}

std::string_view secret_bytes(const Secret& value) {
  if (!value) return {};
  gsize size = 0;
  const auto* bytes = secret_value_get(value.get(), &size);
  return {bytes, size};
}

plainroot_auth_result_v1 read_profile_secret(const plainroot_auth_profile* profile,
                                             plainroot_auth_operation* operation,
                                             Secret& value) {
  value.reset();
  Keyring keyring(operation);
  const auto result = keyring.find(profile);
  if (result != PLAINROOT_AUTH_OK) return result;
  if (!secret_item_load_secret_sync(keyring.item(), keyring.cancellable, &keyring.error))
    return keyring.failure();
  Secret loaded(secret_item_get_secret(keyring.item()));
  if (!loaded) return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  value = std::move(loaded);
  return PLAINROOT_AUTH_OK;
}

plainroot_auth_result_v1 write_profile_secret(const plainroot_auth_profile* profile,
                                              const Secret& secret,
                                              plainroot_auth_operation* operation) {
  Keyring keyring(operation);
  const auto found = keyring.find(profile);
  if (found != PLAINROOT_AUTH_OK && found != PLAINROOT_AUTH_MISSING) return found;
  if (keyring.error != nullptr) return keyring.failure();
  if (found == PLAINROOT_AUTH_OK) {
    return secret_item_set_secret_sync(keyring.item(), secret.get(),
                                       keyring.cancellable, &keyring.error)
        ? PLAINROOT_AUTH_OK : keyring.mutation_failure();
  }
  const auto collection = keyring.default_collection();
  if (!collection) return keyring.failure();
  if (secret_collection_get_locked(collection.get())) return PLAINROOT_AUTH_LOCKED;
  const Object<SecretItem> created(
      secret_item_create_sync(collection.get(), schema_for(profile->provider), keyring.attributes.get(),
                             profile->provider == PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE
                                  ? "Plainroot GitHub OAuth profile" : "Plainroot IDE provider credential", secret.get(),
                             SECRET_ITEM_CREATE_REPLACE, keyring.cancellable, &keyring.error),
      g_object_unref);
  return created ? PLAINROOT_AUTH_OK : keyring.mutation_failure();
}

bool operation_canceled(const plainroot_auth_operation* operation) {
  return operation != nullptr && g_cancellable_is_cancelled(operation->cancel);
}

}  // namespace plainroot::auth

extern "C" {

plainroot_auth_result_v1 plainroot_auth_profile_open_v1(
    uint32_t provider, const char* name, size_t name_size, plainroot_auth_profile** out_profile) {
  if (out_profile == nullptr) return PLAINROOT_AUTH_INVALID_ARGUMENT;
  *out_profile = nullptr;
  const char* attribute = provider_attribute(provider);
  if (attribute == nullptr || name == nullptr || !valid_profile({name, name_size}))
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  try {
    *out_profile = new plainroot_auth_profile{provider, std::string(name, name_size)};
    return PLAINROOT_AUTH_OK;
  } catch (const std::bad_alloc&) {
    return PLAINROOT_AUTH_OUT_OF_MEMORY;
  }
}

void plainroot_auth_profile_destroy_v1(plainroot_auth_profile* profile) {
  delete profile;
}

plainroot_auth_operation* plainroot_auth_operation_create_v1() {
  auto* operation = new (std::nothrow) plainroot_auth_operation{};
  if (operation) operation->cancel = g_cancellable_new();
  return operation;
}

void plainroot_auth_operation_cancel_v1(plainroot_auth_operation* operation) {
  if (operation) g_cancellable_cancel(operation->cancel);
}

void plainroot_auth_operation_destroy_v1(plainroot_auth_operation* operation) {
  if (operation) g_object_unref(operation->cancel);
  delete operation;
}

plainroot_auth_result_v1 plainroot_auth_profile_probe_v1(
    const plainroot_auth_profile* profile, plainroot_auth_operation* operation) {
  Keyring keyring(operation);
  return keyring.find(profile);
}

plainroot_auth_result_v1 plainroot_auth_profile_get_view_v1(
    const plainroot_auth_profile* profile, plainroot_auth_operation* operation,
    plainroot_auth_profile_view_v1* out_view) {
  if (profile == nullptr || out_view == nullptr || out_view->struct_size < sizeof(*out_view))
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  *out_view = {};
  out_view->struct_size = sizeof(*out_view);
  out_view->provider = profile->provider;
  out_view->capabilities = PLAINROOT_AUTH_CAPABILITY_REMOVE_LOCAL;
  std::memcpy(out_view->name, profile->name.data(), profile->name.size());

  if (profile->provider == PLAINROOT_AUTH_OPENAI_API_KEY) {
    out_view->capabilities |= PLAINROOT_AUTH_CAPABILITY_SAVE_STATIC |
        PLAINROOT_AUTH_CAPABILITY_OPENAI_RESPONSES;
    std::strcpy(out_view->resource_origin, "https://api.openai.com");
    return plainroot_auth_profile_probe_v1(profile, operation);
  }
  std::strcpy(out_view->resource_origin, "https://api.github.com");
  out_view->capabilities |= PLAINROOT_AUTH_CAPABILITY_GITHUB_ACCOUNT |
      PLAINROOT_AUTH_CAPABILITY_GITHUB_REPOSITORIES;
  if (profile->provider == PLAINROOT_AUTH_GITHUB_PAT) {
    out_view->capabilities |= PLAINROOT_AUTH_CAPABILITY_SAVE_STATIC |
        PLAINROOT_AUTH_CAPABILITY_GITHUB_GIT_CONFIG;
    return plainroot_auth_profile_probe_v1(profile, operation);
  }
  out_view->capabilities |= PLAINROOT_AUTH_CAPABILITY_DEVICE_SIGN_IN |
      PLAINROOT_AUTH_CAPABILITY_REFRESH;
  try {
    plainroot::auth::OAuthRecord record;
    auto result = plainroot::auth::read_oauth_record(*profile, operation, record);
    if (result != PLAINROOT_AUTH_OK) return result;
    if (record.pending) {
      plainroot::auth::OAuthProfileLock lock;
      result = lock.acquire(*profile, operation, false);
      if (result != PLAINROOT_AUTH_OK) return result;
      result = plainroot::auth::read_oauth_record(*profile, operation, record);
      if (result != PLAINROOT_AUTH_OK) return result;
    }
    out_view->verified_account_id = record.account_id;
    out_view->refresh_expires_unix_seconds = record.refresh_expires;
    return record.pending || record.refresh_expires <= g_get_real_time() / G_USEC_PER_SEC
        ? PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED : PLAINROOT_AUTH_OK;
  } catch (const std::bad_alloc&) {
    return PLAINROOT_AUTH_OUT_OF_MEMORY;
  }
}

plainroot_auth_result_v1 plainroot_auth_profile_set_credential_v1(
    const plainroot_auth_profile* profile, const char* value, size_t value_size,
    plainroot_auth_operation* operation) {
  if (profile == nullptr || value == nullptr || !plainroot::auth::valid_credential({value, value_size}))
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  if (profile->provider == PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE)
    return PLAINROOT_AUTH_INVALID_ARGUMENT;
  const plainroot::auth::Secret secret(secret_value_new(value, value_size, "text/plain"));
  const auto result = plainroot::auth::write_profile_secret(profile, secret, operation);
  if (result != PLAINROOT_AUTH_OUTCOME_UNKNOWN) return result;
  plainroot::auth::Secret observed;
  if (plainroot::auth::read_profile_secret(profile, nullptr, observed) == PLAINROOT_AUTH_OK &&
      plainroot::auth::secret_bytes(observed) == plainroot::auth::secret_bytes(secret))
    return PLAINROOT_AUTH_OK;
  return result;
}

plainroot_auth_result_v1 plainroot_auth_profile_remove_credential_v1(
    const plainroot_auth_profile* profile, plainroot_auth_operation* operation) {
  plainroot::auth::OAuthProfileLock lock;
  if (profile != nullptr && profile->provider == PLAINROOT_AUTH_GITHUB_OAUTH_DEVICE) {
    const auto acquired = lock.acquire(*profile, operation);
    if (acquired != PLAINROOT_AUTH_OK) return acquired;
    plainroot::auth::invalidate_oauth_cache(*profile);
  }
  Keyring keyring(operation);
  const auto result = keyring.find(profile);
  if (result != PLAINROOT_AUTH_OK) return result;
  if (secret_item_delete_sync(keyring.item(), keyring.cancellable, &keyring.error))
    return PLAINROOT_AUTH_OK;
  const auto removal = keyring.mutation_failure();
  if (removal == PLAINROOT_AUTH_OUTCOME_UNKNOWN &&
      plainroot_auth_profile_probe_v1(profile, nullptr) == PLAINROOT_AUTH_MISSING)
    return PLAINROOT_AUTH_OK;
  return removal;
}

plainroot_auth_result_v1 plainroot_auth_profile_unlock_v1(
    const plainroot_auth_profile* profile, plainroot_auth_operation* operation) {
  Keyring keyring(operation);
  const auto result = keyring.find(profile);
  if (result != PLAINROOT_AUTH_LOCKED && result != PLAINROOT_AUTH_MISSING) return result;
  if (keyring.error != nullptr) return keyring.failure();

  Object<SecretCollection> collection(nullptr, g_object_unref);
  GObject* target = nullptr;
  if (result == PLAINROOT_AUTH_LOCKED) {
    target = G_OBJECT(keyring.item());
  } else {
    collection = keyring.default_collection();
    if (!collection) return keyring.failure();
    if (!secret_collection_get_locked(collection.get())) return PLAINROOT_AUTH_OK;
    target = G_OBJECT(collection.get());
  }
  GList requested{target, nullptr, nullptr};
  const int unlocked = secret_service_unlock_sync(keyring.service.get(), &requested,
                                                  keyring.cancellable, nullptr, &keyring.error);
  if (keyring.error != nullptr) return keyring.failure();
  return unlocked > 0 ? PLAINROOT_AUTH_OK : PLAINROOT_AUTH_CANCELLED;
}

}  // extern "C"
