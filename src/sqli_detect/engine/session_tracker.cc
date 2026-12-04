/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#include "session_tracker.h"

#include <algorithm>

namespace sqli_detect {

SessionTracker::SessionTracker(unsigned window, unsigned burst,
                               size_t max_keys)
    : window_(window ? window : 1),
      burst_(burst ? burst : 1),
      max_keys_(max_keys ? max_keys : 1) {}

bool SessionTracker::record(std::string_view key, uint64_t now) {
  auto it = keys_.find(std::string(key));
  if (it == keys_.end()) {
    if (keys_.size() >= max_keys_) evict(now);
    it = keys_.emplace(std::string(key), Entry()).first;
  }
  Entry &e = it->second;
  const uint64_t oldest = now >= window_ ? now - window_ + 1 : 0;
  auto keep = std::lower_bound(e.times.begin(), e.times.end(), oldest);
  e.times.erase(e.times.begin(), keep);
  e.times.push_back(now);
  if (e.times.size() > burst_)
    e.times.erase(e.times.begin(), e.times.end() - burst_);
  e.last = now;
  return e.times.size() >= burst_;
}

void SessionTracker::evict(uint64_t now) {
  // Drop keys with no signal in the window.
  const uint64_t oldest = now >= window_ ? now - window_ + 1 : 0;
  for (auto it = keys_.begin(); it != keys_.end();)
    it = it->second.last < oldest ? keys_.erase(it) : std::next(it);
  if (keys_.size() < max_keys_) return;
  // Still full: drop the least recently seen tenth.
  std::vector<uint64_t> lasts;
  lasts.reserve(keys_.size());
  for (const auto &kv : keys_) lasts.push_back(kv.second.last);
  const size_t cut = std::max<size_t>(1, lasts.size() / 10);
  std::nth_element(lasts.begin(), lasts.begin() + (cut - 1), lasts.end());
  const uint64_t limit = lasts[cut - 1];
  for (auto it = keys_.begin(); it != keys_.end() && keys_.size() >= max_keys_;)
    it = it->second.last <= limit ? keys_.erase(it) : std::next(it);
}

}  // namespace sqli_detect
