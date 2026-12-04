/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#include "processor.h"

#include <cstdio>
#include <ctime>

#include "common/vendor_format.h"

namespace sqli_detect {

void append_json_string(std::string &out, std::string_view s) {
  static const char kHex[] = "0123456789abcdef";
  const size_t n = s.size();
  for (size_t i = 0; i < n;) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80) {
      switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
          if (c < 0x20 || c == 0x7f) {
            out += "\\u00";
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 15]);
          } else {
            out.push_back(static_cast<char>(c));
          }
      }
      ++i;
      continue;
    }
    // multi-byte UTF-8: copy a valid sequence, else U+FFFD for this byte
    size_t len = 0;
    unsigned min = 0;
    if ((c & 0xE0) == 0xC0) { len = 2; min = 0x80; }
    else if ((c & 0xF0) == 0xE0) { len = 3; min = 0x800; }
    else if ((c & 0xF8) == 0xF0) { len = 4; min = 0x10000; }
    bool ok = len && i + len <= n;
    unsigned cp = len ? (c & (0x7F >> len)) : 0;
    for (size_t k = 1; ok && k < len; ++k) {
      const unsigned char d = static_cast<unsigned char>(s[i + k]);
      if ((d & 0xC0) != 0x80) ok = false;
      cp = (cp << 6) | (d & 0x3F);
    }
    if (ok && (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)))
      ok = false;
    if (ok) {
      out.append(s.substr(i, len));
      i += len;
    } else {
      out += "\\ufffd";
      ++i;
    }
  }
}

void format_detection(std::string &out, const Record &r, const Result &res,
                      std::string_view serverhost) {
  char ts[32];
  struct tm tm;
  localtime_r(&r.ts, &tm);
  strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);

  out += "{\"ts\":\"";
  out += ts;
  out += "\",\"serverhost\":\"";
  append_json_string(out, serverhost);
  out += "\",\"user\":\"";
  append_json_string(out, r.user);
  out += "\",\"host\":\"";
  append_json_string(out, r.host);
  out += "\",\"ip\":\"";
  append_json_string(out, r.ip);
  out += "\",\"conn_id\":";
  out += std::to_string(r.conn_id);
  out += ",\"db\":\"";
  append_json_string(out, r.db);
  out += "\",\"retcode\":";
  out += std::to_string(r.error_code);
  out += ",\"score\":";
  out += std::to_string(res.score);
  out += ",\"rules\":[";
  append_rule_names(res.hits, &out);
  out += "],\"query\":\"";
  std::string masked;
  sqli_detect_vendor::append_masked(masked, r.query);
  append_json_string(out, masked);
  out += "\"}\n";
}

void Processor::process(Record &r) {
  try {
    if (is_noise(r.query)) return;
    const uint64_t dis_bits = settings_.disabled.load(std::memory_order_relaxed);
    const RuleSet disabled(dis_bits);
    Input in;
    in.query = r.query;
    in.error_code = r.error_code;
    in.error_message = r.error_message;
    in.stacked = r.stacked;
    Result res = analyze(in, disabled);

    const unsigned window = settings_.session_window.load(std::memory_order_relaxed);
    const unsigned burst = settings_.session_burst.load(std::memory_order_relaxed);
    if (burst > 0) {
      if (window != tracker_window_ || burst != tracker_burst_) {
        tracker_ = SessionTracker(window, burst);
        tracker_window_ = window;
        tracker_burst_ = burst;
      }
      if (is_session_signal(res, r.error_code)) {
        std::string key = r.user;
        key += '@';
        key += r.ip.empty() ? r.host : r.ip;
        if (tracker_.record(key, static_cast<uint64_t>(r.ts)))
          res.add(R_SESSION_BURST, disabled);
      }
    }

    if (res.score < static_cast<int>(settings_.threshold.load(std::memory_order_relaxed)))
      return;
    detections_.fetch_add(1, std::memory_order_relaxed);
    line_.clear();
    format_detection(line_, r, res, serverhost_);
    if (!sink_(line_)) write_failures_.fetch_add(1, std::memory_order_relaxed);
  } catch (...) {
    // never let an exception reach the server (std::bad_alloc)
  }
}

}  // namespace sqli_detect
