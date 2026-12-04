/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#ifndef SQLI_DETECT_ENGINE_SESSION_TRACKER_H
#define SQLI_DETECT_ENGINE_SESSION_TRACKER_H

// Session correlation: counts suspicious statements (see is_session_signal)
// per key (user@ip) in a sliding time window. Automated scanners send many
// probes in a short time; each probe alone may stay below the threshold
// (AND 1=1, ORDER BY 10, a quote that breaks the statement).
//
// Not thread safe: used by the single detection worker thread.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace sqli_detect {

class SessionTracker {
 public:
  // window: seconds; burst: signals in the window that make a burst;
  // max_keys: memory bound (oldest keys are dropped first).
  explicit SessionTracker(unsigned window = 60, unsigned burst = 5,
                          size_t max_keys = 10000);

  // Records one signal for key at time now (seconds). Returns true when the
  // key has at least `burst` signals in the window, this one included.
  bool record(std::string_view key, uint64_t now);

  size_t size() const { return keys_.size(); }
  unsigned window() const { return window_; }
  unsigned burst() const { return burst_; }

 private:
  struct Entry {
    std::vector<uint64_t> times;  // ascending, at most burst_ entries
    uint64_t last = 0;
  };
  void evict(uint64_t now);

  unsigned window_;
  unsigned burst_;
  size_t max_keys_;
  std::unordered_map<std::string, Entry> keys_;
};

}  // namespace sqli_detect

#endif
