#include "oauth_store.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

namespace plainroot::auth {
namespace {

constexpr std::string_view kRecordVersion = "2";
constexpr int64_t kLockWaitUs = 2 * G_USEC_PER_SEC;
constexpr size_t kCacheCapacity = 16;

struct CacheEntry {
  std::string profile;
  std::string client_id;
  uint64_t account_id = 0;
  uint64_t generation = 0;
  int64_t deadline = 0;
  Secret access;
};

std::mutex cache_mutex;
std::array<CacheEntry, kCacheCapacity> token_cache;

auto cache_entry_for(std::string_view profile) {
  return std::ranges::find(token_cache, profile, &CacheEntry::profile);
}

bool secure_owner(int fd, mode_t required_type, mode_t permissions) {
  struct stat info{};
  return fd >= 0 && fstat(fd, &info) == 0 && info.st_uid == getuid() &&
      (info.st_mode & S_IFMT) == required_type && (info.st_mode & 0777) == permissions &&
      (required_type != S_IFREG || info.st_nlink == 1);
}

bool split_record(std::string_view encoded, std::array<std::string_view, 7>& fields) {
  for (size_t index = 0; index + 1 < fields.size(); ++index) {
    const size_t delimiter = encoded.find('\n');
    if (delimiter == std::string_view::npos) return false;
    fields[index] = encoded.substr(0, delimiter);
    encoded.remove_prefix(delimiter + 1);
  }
  fields.back() = encoded;
  return true;
}

template <typename T>
bool unsigned_number(std::string_view text, T& out) {
  if (text.empty()) return false;
  const auto result = std::from_chars(text.data(), text.data() + text.size(), out);
  return result.ec == std::errc{} && result.ptr == text.data() + text.size() && out > 0;
}

std::string state_directory() {
  const char* state = g_getenv("XDG_STATE_HOME");
  if (state != nullptr && state[0] == '/') return state;
  return std::string(g_get_home_dir()) + "/.local/state";
}

std::string generation_filename(const plainroot_auth_profile& profile) {
  return "github-" + profile.name + ".generation";
}

bool sync_directory(const std::string& path) {
  const int fd = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return false;
  const bool synced = fsync(fd) == 0;
  close(fd);
  return synced;
}

}  // namespace

bool valid_github_client_id(std::string_view id) {
  return !id.empty() && id.size() <= 128 && std::ranges::all_of(id, [](unsigned char c) {
    return g_ascii_isalnum(c) || c == '.' || c == '-' || c == '_';
  });
}

bool new_oauth_generation(uint64_t& generation) {
  ssize_t result;
  do {
    result = getrandom(&generation, sizeof(generation), 0);
  } while (result < 0 && errno == EINTR);
  return result == sizeof(generation) && generation != 0;
}

OAuthProfileLock::~OAuthProfileLock() {
  if (fd_ >= 0) close(fd_);
}

plainroot_auth_result_v1 OAuthProfileLock::acquire(const plainroot_auth_profile& profile,
                                                   plainroot_auth_operation* operation, bool wait) {
  if (operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;
  const char* runtime = g_getenv("XDG_RUNTIME_DIR");
  if (runtime == nullptr || runtime[0] != '/') return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  const int parent = open(runtime, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (!secure_owner(parent, S_IFDIR, 0700)) {
    if (parent >= 0) close(parent);
    return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  }
  constexpr const char* directory = "plainroot-auth";
  if (mkdirat(parent, directory, 0700) < 0 && errno != EEXIST) {
    close(parent);
    return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  }
  const int dir = openat(parent, directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  close(parent);
  if (!secure_owner(dir, S_IFDIR, 0700)) {
    if (dir >= 0) close(dir);
    return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  }
  char file[80]{};
  constexpr std::string_view prefix = "github-";
  std::memcpy(file, prefix.data(), prefix.size());
  std::memcpy(file + prefix.size(), profile.name.data(), profile.name.size());
  std::memcpy(file + prefix.size() + profile.name.size(), ".lock", 5);
  fd_ = openat(dir, file, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
  close(dir);
  if (!secure_owner(fd_, S_IFREG, 0600)) return PLAINROOT_AUTH_STORE_UNAVAILABLE;

  const int64_t deadline = g_get_monotonic_time() + kLockWaitUs;
  while (flock(fd_, LOCK_EX | LOCK_NB) != 0) {
    if (errno != EWOULDBLOCK && errno != EINTR) return PLAINROOT_AUTH_SYSTEM_ERROR;
    if (operation_canceled(operation)) return PLAINROOT_AUTH_CANCELLED;
    if (!wait || g_get_monotonic_time() >= deadline) return PLAINROOT_AUTH_PROFILE_BUSY;
    g_usleep(10000);
  }
  return operation_canceled(operation) ? PLAINROOT_AUTH_CANCELLED : PLAINROOT_AUTH_OK;
}

plainroot_auth_result_v1 read_oauth_generation(const plainroot_auth_profile& profile,
                                              OAuthGeneration& generation) {
  const auto path = state_directory() + "/plainroot/auth";
  const auto filename = generation_filename(profile);
  const int directory = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (directory < 0 && errno == ENOENT) return PLAINROOT_AUTH_MISSING;
  if (!secure_owner(directory, S_IFDIR, 0700)) {
    if (directory >= 0) close(directory);
    return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  }
  const int fd = openat(directory, filename.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  const int open_error = errno;
  close(directory);
  if (fd < 0 && open_error == ENOENT) return PLAINROOT_AUTH_MISSING;
  if (!secure_owner(fd, S_IFREG, 0600)) {
    if (fd >= 0) close(fd);
    return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  }

  char buffer[23];  // An optional removal marker, twenty digits, a newline, and room for overflow.
  ssize_t size;
  do {
    size = read(fd, buffer, sizeof(buffer));
  } while (size < 0 && errno == EINTR);
  close(fd);
  if (size < 0) return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  if (size < 2 || size >= static_cast<ssize_t>(sizeof(buffer)) || buffer[size - 1] != '\n')
    return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  generation.removed = buffer[0] == '-';
  const char* start = buffer + generation.removed;
  const auto end = buffer + size - 1;
  const auto parsed = std::from_chars(start, end, generation.value);
  return parsed.ec == std::errc{} && parsed.ptr == end ? PLAINROOT_AUTH_OK : PLAINROOT_AUTH_STORE_UNAVAILABLE;
}

plainroot_auth_result_v1 check_oauth_generation(const plainroot_auth_profile& profile,
                                               const OAuthRecord& record) {
  OAuthGeneration expected;
  const auto result = read_oauth_generation(profile, expected);
  // Older profiles gain an expected generation on their next mutation.
  if (result == PLAINROOT_AUTH_MISSING)
    return record.generation_required ? PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED : PLAINROOT_AUTH_OK;
  if (result != PLAINROOT_AUTH_OK) return result;
  return expected == OAuthGeneration{record.generation}
      ? PLAINROOT_AUTH_OK : PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;
}

plainroot_auth_result_v1 write_oauth_generation(const plainroot_auth_profile& profile,
                                               OAuthGeneration generation) {
  const auto state = state_directory();
  const auto parent = state + "/plainroot";
  const auto directory = parent + "/auth";
  if (g_mkdir_with_parents(directory.c_str(), 0700) < 0) return PLAINROOT_AUTH_STORE_UNAVAILABLE;
  const int fd = open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  const bool owned = secure_owner(fd, S_IFDIR, 0700);
  if (fd >= 0) close(fd);
  if (!owned || !sync_directory(parent) || !sync_directory(state) || !sync_directory(state + "/.."))
    return PLAINROOT_AUTH_STORE_UNAVAILABLE;

  const auto path = directory + '/' + generation_filename(profile);
  const auto contents = (generation.removed ? "-" : "") + std::to_string(generation.value) + '\n';
  // A keyring can acknowledge a write before flushing it. Keep the expected
  // generation durable outside the keyring so its restart cannot replay a grant.
  const auto flags = static_cast<GFileSetContentsFlags>(G_FILE_SET_CONTENTS_CONSISTENT |
      G_FILE_SET_CONTENTS_DURABLE);
  return g_file_set_contents_full(path.c_str(), contents.c_str(), contents.size(), flags, 0600, nullptr)
      ? PLAINROOT_AUTH_OK : PLAINROOT_AUTH_STORE_UNAVAILABLE;
}

plainroot_auth_result_v1 read_oauth_record(const plainroot_auth_profile& profile,
                                          plainroot_auth_operation* operation, OAuthRecord& record) {
  Secret secret;
  const auto result = read_profile_secret(&profile, operation, secret);
  if (result != PLAINROOT_AUTH_OK) return result;
  std::array<std::string_view, 7> fields{};
  const auto encoded = secret_bytes(secret);
  if (encoded.size() > 1250 || !split_record(encoded, fields) ||
      (fields[0] != kRecordVersion && fields[0] != "1") || !valid_github_client_id(fields[1]) ||
      !unsigned_number(fields[2], record.account_id) ||
      !unsigned_number(fields[3], record.generation) ||
      !unsigned_number(fields[4], record.refresh_expires) ||
      (fields[5] != "0" && fields[5] != "1") || !valid_credential(fields[6]))
    return PLAINROOT_AUTH_REAUTHORIZATION_REQUIRED;
  record.client_id.assign(fields[1]);
  record.pending = fields[5] == "1";
  record.refresh.reset(secret_value_new(fields[6].data(), fields[6].size(), "text/plain"));
  record.generation_required = fields[0] == kRecordVersion;
  return PLAINROOT_AUTH_OK;
}

plainroot_auth_result_v1 write_oauth_record(const plainroot_auth_profile& profile,
                                           plainroot_auth_operation* operation,
                                           const OAuthRecord& record) {
  auto buffer = std::string(kRecordVersion) + "\n" + record.client_id + "\n" +
      std::to_string(record.account_id) + "\n" + std::to_string(record.generation) + "\n" +
      std::to_string(record.refresh_expires) + "\n" + (record.pending ? "1\n" : "0\n");
  const auto refresh = secret_bytes(record.refresh);
  buffer.reserve(buffer.size() + refresh.size());
  buffer.append(refresh);
  const Secret secret(secret_value_new(buffer.data(), buffer.size(), "text/plain"));
  explicit_bzero(buffer.data(), buffer.size());
  const auto result = write_profile_secret(&profile, secret, operation);
  if (result != PLAINROOT_AUTH_OUTCOME_UNKNOWN) return result;

  Secret observed;
  if (read_profile_secret(&profile, nullptr, observed) == PLAINROOT_AUTH_OK &&
      secret_bytes(observed) == secret_bytes(secret))
    return PLAINROOT_AUTH_OK;
  return result;
}

Secret cached_oauth_access(const plainroot_auth_profile& profile, const OAuthRecord& record) {
  std::lock_guard guard(cache_mutex);
  const auto found = cache_entry_for(profile.name);
  if (found == token_cache.end()) return {};
  if (record.pending || found->deadline <= g_get_monotonic_time() ||
      found->account_id != record.account_id || found->client_id != record.client_id ||
      found->generation != record.generation) {
    *found = {};
    return {};
  }
  return Secret(secret_value_ref(found->access.get()));
}

void cache_oauth_access(const plainroot_auth_profile& profile, const OAuthRecord& record,
                       const Secret& access, int64_t deadline) {
  CacheEntry entry{profile.name, record.client_id, record.account_id, record.generation, deadline,
                   Secret(secret_value_ref(access.get()))};
  std::lock_guard guard(cache_mutex);
  auto found = cache_entry_for(profile.name);
  if (found == token_cache.end())
    found = std::ranges::min_element(token_cache, {}, &CacheEntry::deadline);
  *found = std::move(entry);
}

void invalidate_oauth_cache(const plainroot_auth_profile& profile) {
  std::lock_guard guard(cache_mutex);
  const auto found = cache_entry_for(profile.name);
  if (found != token_cache.end()) *found = {};
}

}  // namespace plainroot::auth
