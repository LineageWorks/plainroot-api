#pragma once

#include "auth_internal.hpp"

namespace plainroot::auth {

class OAuthProfileLock {
 public:
  OAuthProfileLock() = default;
  OAuthProfileLock(const OAuthProfileLock&) = delete;
  OAuthProfileLock& operator=(const OAuthProfileLock&) = delete;
  ~OAuthProfileLock();
  plainroot_auth_result_v1 acquire(const plainroot_auth_profile& profile,
                                   plainroot_auth_operation* operation,
                                   bool wait = true);

 private:
  int fd_ = -1;
};

struct OAuthRecord {
  std::string client_id;
  uint64_t account_id = 0;
  uint64_t generation = 0;
  int64_t refresh_expires = 0;
  bool pending = false;
  Secret refresh;
  bool generation_required = false;
};

bool valid_github_client_id(std::string_view id);

struct OAuthGeneration {
  uint64_t value = 0;
  bool removed = false;
  bool operator==(const OAuthGeneration&) const = default;
};

bool new_oauth_generation(uint64_t& generation);
plainroot_auth_result_v1 read_oauth_generation(const plainroot_auth_profile& profile,
                                              OAuthGeneration& generation);
plainroot_auth_result_v1 check_oauth_generation(const plainroot_auth_profile& profile,
                                               const OAuthRecord& record);
plainroot_auth_result_v1 write_oauth_generation(const plainroot_auth_profile& profile,
                                               OAuthGeneration generation);

plainroot_auth_result_v1 read_oauth_record(const plainroot_auth_profile& profile,
                                          plainroot_auth_operation* operation,
                                          OAuthRecord& record);
plainroot_auth_result_v1 write_oauth_record(const plainroot_auth_profile& profile,
                                           plainroot_auth_operation* operation,
                                           const OAuthRecord& record);

Secret cached_oauth_access(const plainroot_auth_profile& profile, const OAuthRecord& record);
void cache_oauth_access(const plainroot_auth_profile& profile, const OAuthRecord& record,
                       const Secret& access, int64_t deadline);
void invalidate_oauth_cache(const plainroot_auth_profile& profile);

}  // namespace plainroot::auth
