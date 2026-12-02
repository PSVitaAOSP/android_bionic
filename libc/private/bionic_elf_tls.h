/*
 * Copyright (C) 2026 The Android Open Source Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#pragma once

// ELF TLS (ARM, variant 1), after Android 10's bionic. Each thread has one static TLS block:
// the TCB (bionic_tcb, the thread pointer at its slot 0), the executable's segment, then the
// segments of the libraries loaded at start. A library loaded later gets its block on demand
// through the thread's DTV (__tls_get_addr).

#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/cdefs.h>

struct bionic_tcb;

struct TlsSegment {
  size_t size = 0;
  size_t alignment = 1;
  const void* init_ptr = "";  // never null, even with no initial data
  size_t init_size = 0;
};

// The PT_TLS segment among a module's program headers, if it has one.
__LIBC_HIDDEN__ bool __bionic_get_tls_segment(const ElfW(Phdr)* phdr_table, size_t phdr_count,
                                              ElfW(Addr) load_bias, TlsSegment* out);
// A power of two, at most a page (bionic aligns no further).
__LIBC_HIDDEN__ bool __bionic_check_tls_alignment(size_t* alignment);

class StaticTlsLayout {
 public:
  constexpr StaticTlsLayout() {}

  size_t offset_bionic_tcb() const { return offset_bionic_tcb_; }
  // The thread pointer's offset from the start of the block.
  size_t offset_thread_pointer() const;
  size_t size() const { return offset_; }
  size_t alignment() const { return alignment_; }

  // The TCB and the executable's segment (null without one); returns the segment's offset.
  size_t reserve_exe_segment_and_tcb(const TlsSegment* exe_segment, const char* progname);
  size_t reserve_solib_segment(const TlsSegment& segment) {
    return reserve(segment.size, segment.alignment);
  }
  void finish_layout();

 private:
  size_t reserve(size_t size, size_t alignment);
  size_t round_up(size_t value, size_t alignment);

  size_t offset_ = 0;
  size_t alignment_ = 1;
  bool overflowed_ = false;
  size_t offset_bionic_tcb_ = SIZE_MAX;
};

static constexpr size_t kTlsGenerationNone = 0;
static constexpr size_t kTlsGenerationFirst = 1;

// Module IDs start at 1; 0 is an unresolved weak symbol's.
static constexpr size_t kTlsUninitializedModuleId = 0;
static inline size_t __tls_module_id_to_idx(size_t id) { return id - 1; }
static inline size_t __tls_module_idx_to_id(size_t idx) { return idx + 1; }

struct TlsModule {
  TlsSegment segment;
  // The segment's offset in the static block, or SIZE_MAX for a module with dynamic TLS.
  size_t static_offset = SIZE_MAX;
  // The generation the module was loaded in: a DTV older than that holds a stale block for
  // this index (a module unloaded since).
  size_t first_generation = kTlsGenerationNone;
  void* soinfo_ptr = nullptr;  // the linker's
};

// The modules with TLS segments. The linker fills it (static executables: libc's start); the
// module table is read and written under rwlock.
struct TlsModules {
    constexpr TlsModules() : generation(kTlsGenerationFirst) {}

  // Advanced each time a module with TLS is loaded or unloaded.
  _Atomic(size_t) generation;
  pthread_rwlock_t rwlock = PTHREAD_RWLOCK_INITIALIZER;
  size_t module_count = 0;
  TlsModule* module_table = nullptr;  // module ID 1 at index 0
};

// Copies the initial data of every module in static TLS into a new thread's block.
__LIBC_HIDDEN__ void __init_static_tls(void* static_tls);

// A thread's dynamic thread vector: each module's TLS block of this thread, allocated on
// first use. Replaced DTVs are kept on the `next` list until the thread exits, as a signal
// handler may have replaced the one __tls_get_addr's fast path was reading.
struct TlsDtv {
  size_t count;
  TlsDtv* next;
  size_t generation;
  void* modules[];
};

struct TlsIndex {
  size_t module_id;
  size_t offset;
};

extern "C" void* __tls_get_addr(const TlsIndex* ti);

// A copy of tls_modules.generation that __tls_get_addr's fast path reads.
__LIBC_HIDDEN__ extern _Atomic(size_t) __libc_tls_generation_copy;

// The thread's dynamic TLS blocks and DTVs, when it exits.
__LIBC_HIDDEN__ void __free_dynamic_tls(bionic_tcb* tcb);
// A new thread's DTV: the empty one, of no generation.
__LIBC_HIDDEN__ void __init_tcb_dtv(bionic_tcb* tcb);
