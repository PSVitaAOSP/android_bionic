/*
 * Copyright (C) 2017 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <signal.h>

#include "private/bionic_macros.h"
#include "private/kernel_sigset_t.h"

extern "C" int __rt_sigprocmask(int, const kernel_sigset_t*, kernel_sigset_t*, size_t);

// Blocks every signal, real-time ones included (sigprocmask's sigset_t holds 32 on LP32).
class ScopedSignalBlocker {
 public:
  ScopedSignalBlocker() {
    kernel_sigset_t set;
    set.fill();
    __rt_sigprocmask(SIG_BLOCK, &set, &old_set_, sizeof(set));
  }

  ~ScopedSignalBlocker() {
    __rt_sigprocmask(SIG_SETMASK, &old_set_, nullptr, sizeof(old_set_));
  }

 private:
  kernel_sigset_t old_set_;

  DISALLOW_COPY_AND_ASSIGN(ScopedSignalBlocker);
};
