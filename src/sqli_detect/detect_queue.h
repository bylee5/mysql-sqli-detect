/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#ifndef SQLI_DETECT_DETECT_QUEUE_H
#define SQLI_DETECT_DETECT_QUEUE_H

// Hand-off from the session threads to the detection worker thread.
//
// Session threads only copy the statement into the queue (push never
// blocks: when the queue holds more than `capacity` bytes the record is
// dropped and counted). One worker thread takes the records in batches and
// runs the handler on each. Does not depend on server internals.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace sqli_detect {

struct Record {
  time_t ts = 0;
  unsigned long conn_id = 0;
  int error_code = 0;
  bool stacked = false;  // 2nd+ statement of a multi-statement packet
  std::string user, host, ip, db;
  std::string error_message;
  std::string query;

  size_t bytes() const {
    return sizeof(Record) + user.size() + host.size() + ip.size() + db.size() +
           error_message.size() + query.size();
  }
};

class DetectQueue {
 public:
  using Handler = std::function<void(Record &)>;

  DetectQueue() = default;
  ~DetectQueue() { stop(); }
  DetectQueue(const DetectQueue &) = delete;
  DetectQueue &operator=(const DetectQueue &) = delete;

  void start(size_t capacity, Handler handler);
  // Processes what is still queued, then stops the worker.
  void stop();
  bool running() const { return running_.load(); }

  // Session threads. False if the record was dropped (queue full / stopped).
  bool push(Record &&r);

  // Waits until everything pushed so far has been handled (tests).
  void drain();

  uint64_t dropped() const { return dropped_.load(); }
  uint64_t handled() const { return handled_.load(); }
  size_t pending_bytes();

 private:
  void loop();

  std::mutex mu_;
  std::condition_variable cv_;       // worker waits for records
  std::condition_variable idle_cv_;  // drain() waits for the worker
  std::deque<Record> q_;
  size_t bytes_ = 0;
  size_t capacity_ = 0;
  bool stop_ = false;
  bool worker_waiting_ = false;
  bool drain_requested_ = false;
  // the worker takes the queued records at least this often
  static constexpr std::chrono::milliseconds kPollInterval{10};
  bool busy_ = false;
  Handler handler_;
  std::thread thread_;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> dropped_{0};
  std::atomic<uint64_t> handled_{0};
};

}  // namespace sqli_detect

#endif
