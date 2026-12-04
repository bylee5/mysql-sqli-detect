/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#include "detect_queue.h"

#include <utility>

namespace sqli_detect {

void DetectQueue::start(size_t capacity, Handler handler) {
  stop();
  std::lock_guard<std::mutex> lk(mu_);
  capacity_ = capacity;
  handler_ = std::move(handler);
  stop_ = false;
  running_ = true;
  thread_ = std::thread([this] { loop(); });
}

void DetectQueue::stop() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!thread_.joinable()) return;
    stop_ = true;
  }
  cv_.notify_all();
  thread_.join();
  running_ = false;
}

bool DetectQueue::push(Record &&r) {
  const size_t b = r.bytes();
  bool wake = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (stop_ || !running_.load(std::memory_order_relaxed) ||
        bytes_ + b > capacity_) {
      dropped_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    q_.push_back(std::move(r));
    bytes_ += b;
    // Wake the worker only when it sleeps: under load it is already busy.
    wake = worker_waiting_;
    worker_waiting_ = false;
  }
  if (wake) cv_.notify_one();
  return true;
}

void DetectQueue::loop() {
  std::deque<Record> batch;
  for (;;) {
    {
      std::unique_lock<std::mutex> lk(mu_);
      busy_ = false;
      if (q_.empty()) idle_cv_.notify_all();
      while (q_.empty() && !stop_) {
        worker_waiting_ = true;
        cv_.wait(lk);
      }
      worker_waiting_ = false;
      if (q_.empty() && stop_) return;
      batch.swap(q_);
      bytes_ = 0;
      busy_ = true;
    }
    for (Record &r : batch) {
      handler_(r);
      handled_.fetch_add(1, std::memory_order_relaxed);
    }
    batch.clear();
  }
}

void DetectQueue::drain() {
  std::unique_lock<std::mutex> lk(mu_);
  idle_cv_.wait(lk, [this] { return (q_.empty() && !busy_) || !thread_.joinable(); });
}

size_t DetectQueue::pending_bytes() {
  std::lock_guard<std::mutex> lk(mu_);
  return bytes_;
}

}  // namespace sqli_detect
