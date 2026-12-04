/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#ifndef SQLI_DETECT_PROCESSOR_H
#define SQLI_DETECT_PROCESSOR_H

// Runs on the detection worker thread: detector + session correlation for
// one queued statement, and the JSON line for a detection.
// Settings are atomics written by SET GLOBAL. Does not depend on server
// internals.

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>

#include "detect_queue.h"
#include "engine/detector.h"
#include "engine/session_tracker.h"

namespace sqli_detect {

struct Settings {
  std::atomic<unsigned> threshold{50};
  std::atomic<uint64_t> disabled{0};  // RuleSet bits
  std::atomic<unsigned> session_window{60};
  std::atomic<unsigned> session_burst{5};  // 0: no session correlation
};

class Processor {
 public:
  // sink receives one complete JSON line (with '\n'); returns false when the
  // line could not be written.
  using Sink = std::function<bool(std::string_view)>;

  Processor(const Settings &s, std::string serverhost, Sink sink)
      : settings_(s), serverhost_(std::move(serverhost)), sink_(std::move(sink)) {}

  void process(Record &r);

  uint64_t detections() const { return detections_.load(); }
  uint64_t write_failures() const { return write_failures_.load(); }

 private:
  const Settings &settings_;
  std::string serverhost_;
  Sink sink_;
  SessionTracker tracker_;
  unsigned tracker_window_ = 0, tracker_burst_ = 0;
  std::string line_;
  std::atomic<uint64_t> detections_{0};
  std::atomic<uint64_t> write_failures_{0};
};

// JSON string content (no quotes): escapes " \ and control characters;
// invalid UTF-8 bytes become U+FFFD.
void append_json_string(std::string &out, std::string_view s);

// The detection record:
// {"ts":"2026-12-04T10:12:20","serverhost":"db-01","user":"app","host":"",
//  "ip":"10.0.0.9","conn_id":23,"db":"shop","retcode":1222,"score":85,
//  "rules":["union_select","err_union_cols"],"query":"..."}
void format_detection(std::string &out, const Record &r, const Result &res,
                      std::string_view serverhost);

}  // namespace sqli_detect

#endif
