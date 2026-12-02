/*
 * Copyright (C) 2019 The Android Open Source Project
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

#include "private/bionic_elf_tls.h"

#include <stdatomic.h>
#include <async_safe/log.h>
#include <string.h>
#include <sys/param.h>
#include <unistd.h>

#include "private/ScopedRWLock.h"
#include "private/ScopedSignalBlocker.h"
#include "private/bionic_allocator.h"
#include "private/bionic_globals.h"
#include "private/bionic_macros.h"
#include "private/bionic_tls.h"

#if !defined(__arm__)
#error "ELF TLS is implemented for ARM only"
#endif

// SIZE_MAX until libc.so's start copies the linker's generation.
__LIBC_HIDDEN__ _Atomic(size_t) __libc_tls_generation_copy = SIZE_MAX;

// The dynamic TLS blocks and DTVs of this binary's threads (libc.so's, or a static
// executable's).
static BionicAllocator g_tls_allocator;

// The DTV slot points at the DTV's generation field.
static inline TlsDtv* __get_tcb_dtv(bionic_tcb* tcb) {
  uintptr_t dtv_slot = reinterpret_cast<uintptr_t>(tcb->tls_slot(TLS_SLOT_DTV));
  return reinterpret_cast<TlsDtv*>(dtv_slot - offsetof(TlsDtv, generation));
}

static inline void __set_tcb_dtv(bionic_tcb* tcb, TlsDtv* val) {
  tcb->tls_slot(TLS_SLOT_DTV) = &val->generation;
}

bool __bionic_get_tls_segment(const ElfW(Phdr)* phdr_table, size_t phdr_count,
                              ElfW(Addr) load_bias, TlsSegment* out) {
  for (size_t i = 0; i < phdr_count; ++i) {
    const ElfW(Phdr)& phdr = phdr_table[i];
    if (phdr.p_type == PT_TLS) {
      out->size = phdr.p_memsz;
      out->alignment = phdr.p_align;
      out->init_ptr = reinterpret_cast<void*>(load_bias + phdr.p_vaddr);
      out->init_size = phdr.p_filesz;
      return true;
    }
  }
  return false;
}

bool __bionic_check_tls_alignment(size_t* alignment) {
  if (*alignment == 0 || !powerof2(*alignment)) {
    return false;
  }
  *alignment = MIN(*alignment, PAGE_SIZE);
  return true;
}

size_t StaticTlsLayout::offset_thread_pointer() const {
  return offset_bionic_tcb_ + (-MIN_TLS_SLOT * sizeof(void*));
}

size_t StaticTlsLayout::reserve_exe_segment_and_tcb(const TlsSegment* exe_segment,
                                                    const char* progname) {
  if (exe_segment == nullptr) {
    offset_bionic_tcb_ = reserve(sizeof(bionic_tcb), alignof(bionic_tcb));
    return 0;
  }

  // The TCB, then the segment, which ARM's linkers place at the thread pointer plus two words,
  // aligned to the segment's alignment. The slots need that distance to be at least
  // MAX_TLS_SLOT + 1 words.
  reserve(sizeof(bionic_tcb), 1);
  const size_t result = reserve(exe_segment->size, exe_segment->alignment);
  const size_t exe_tpoff = BIONIC_ALIGN(sizeof(void*) * 2, exe_segment->alignment);
  const size_t min_bionic_alignment = BIONIC_ROUND_UP_POWER_OF_2(MAX_TLS_SLOT) * sizeof(void*);
  if (exe_tpoff < min_bionic_alignment) {
    async_safe_fatal("error: \"%s\": executable's TLS segment is underaligned: "
                     "alignment is %zu, needs to be at least %zu for ARM Bionic",
                     progname, exe_segment->alignment, min_bionic_alignment);
  }
  offset_bionic_tcb_ = result - exe_tpoff - (-MIN_TLS_SLOT * sizeof(void*));
  return result;
}

void StaticTlsLayout::finish_layout() {
  offset_ = round_up(offset_, alignment_);
  if (overflowed_) {
    async_safe_fatal("error: TLS segments in static TLS overflowed");
  }
}

size_t StaticTlsLayout::reserve(size_t size, size_t alignment) {
  offset_ = round_up(offset_, alignment);
  const size_t result = offset_;
  if (__builtin_add_overflow(offset_, size, &offset_)) overflowed_ = true;
  alignment_ = MAX(alignment_, alignment);
  return result;
}

size_t StaticTlsLayout::round_up(size_t value, size_t alignment) {
  const size_t old_value = value;
  value = BIONIC_ALIGN(value, alignment);
  if (value < old_value) overflowed_ = true;
  return value;
}

// The modules laid out at start come first in the table and keep their static offsets.
void __init_static_tls(void* static_tls) {
  TlsModules& modules = __libc_shared_globals()->tls_modules;
  ScopedSignalBlocker ssb;
  ScopedReadLock locker(&modules.rwlock);

  for (size_t i = 0; i < modules.module_count; ++i) {
    TlsModule& module = modules.module_table[i];
    if (module.static_offset == SIZE_MAX) {
      break;
    }
    if (module.segment.init_size == 0) {
      continue;
    }
    memcpy(static_cast<char*>(static_tls) + module.static_offset,
           module.segment.init_ptr, module.segment.init_size);
  }
}

void __init_tcb_dtv(bionic_tcb* tcb) {
  // The first access to a dynamic TLS variable allocates the thread's DTV.
  static const TlsDtv zero_dtv = {};
  __set_tcb_dtv(tcb, const_cast<TlsDtv*>(&zero_dtv));
}

static inline size_t dtv_size_in_bytes(size_t module_count) {
  return sizeof(TlsDtv) + module_count * sizeof(void*);
}

// A DTV of a power of two bytes, with room for every module loaded.
static size_t calculate_new_dtv_count() {
  size_t loaded_cnt = __libc_shared_globals()->tls_modules.module_count;
  size_t bytes = dtv_size_in_bytes(MAX(1, loaded_cnt));
  if (!powerof2(bytes)) {
    bytes = BIONIC_ROUND_UP_POWER_OF_2(bytes);
  }
  return (bytes - sizeof(TlsDtv)) / sizeof(void*);
}

// The thread's DTV, brought up to the current generation. The caller holds the write lock.
static void update_tls_dtv(bionic_tcb* tcb) {
  const TlsModules& modules = __libc_shared_globals()->tls_modules;

  if (__get_tcb_dtv(tcb)->generation == atomic_load(&modules.generation)) {
    return;
  }

  const size_t old_cnt = __get_tcb_dtv(tcb)->count;
  if (modules.module_count > old_cnt) {
    // The old DTV stays allocated until the thread exits: a signal handler may have interrupted
    // __tls_get_addr's fast path while it read it.
    size_t new_cnt = calculate_new_dtv_count();
    TlsDtv* const old_dtv = __get_tcb_dtv(tcb);
    TlsDtv* const new_dtv = static_cast<TlsDtv*>(g_tls_allocator.alloc(dtv_size_in_bytes(new_cnt)));
    memcpy(new_dtv, old_dtv, dtv_size_in_bytes(old_cnt));
    new_dtv->count = new_cnt;
    new_dtv->next = old_dtv;
    __set_tcb_dtv(tcb, new_dtv);
  }

  TlsDtv* const dtv = __get_tcb_dtv(tcb);

  const StaticTlsLayout& layout = __libc_shared_globals()->static_tls_layout;
  char* static_tls = reinterpret_cast<char*>(tcb) - layout.offset_bionic_tcb();

  for (size_t i = 0; i < dtv->count; ++i) {
    if (i < modules.module_count) {
      const TlsModule& mod = modules.module_table[i];
      if (mod.static_offset != SIZE_MAX) {
        dtv->modules[i] = static_tls + mod.static_offset;
        continue;
      }
      // A block allocated for this module since it was loaded stays.
      if (mod.first_generation != kTlsGenerationNone &&
          mod.first_generation <= dtv->generation) {
        continue;
      }
    }
    // Unloaded, or reloaded since the block was allocated.
    g_tls_allocator.free(dtv->modules[i]);
    dtv->modules[i] = nullptr;
  }

  dtv->generation = atomic_load(&modules.generation);
}

__attribute__((noinline)) static void* tls_get_addr_slow_path(const TlsIndex* ti) {
  TlsModules& modules = __libc_shared_globals()->tls_modules;
  bionic_tcb* tcb = __get_bionic_tcb();

  // A signal handler that reaches __tls_get_addr while this thread holds the write lock would
  // deadlock.
  ScopedSignalBlocker ssb;
  ScopedWriteLock locker(&modules.rwlock);

  update_tls_dtv(tcb);

  TlsDtv* dtv = __get_tcb_dtv(tcb);
  const size_t module_idx = __tls_module_id_to_idx(ti->module_id);
  if (module_idx >= dtv->count || module_idx >= modules.module_count ||
      modules.module_table[module_idx].soinfo_ptr == nullptr) {
    async_safe_fatal("__tls_get_addr: module %zu is not loaded", ti->module_id);
  }
  void* mod_ptr = dtv->modules[module_idx];
  if (mod_ptr == nullptr) {
    const TlsSegment& segment = modules.module_table[module_idx].segment;
    // Zeroed by the allocator.
    mod_ptr = g_tls_allocator.memalign(segment.alignment, segment.size);
    if (segment.init_size > 0) {
      memcpy(mod_ptr, segment.init_ptr, segment.init_size);
    }
    dtv->modules[module_idx] = mod_ptr;
  }

  return static_cast<char*>(mod_ptr) + ti->offset;
}

// Returns the address of a TLS variable: the module's block of this thread plus the offset.
extern "C" void* __tls_get_addr(const TlsIndex* ti) {
  TlsDtv* dtv = __get_tcb_dtv(__get_bionic_tcb());

  // The DTV is current when its generation matches; the module's entry is then null only before
  // the thread's first access. Relaxed: a module this thread reaches was handed to it by a
  // dlopen or another thread with an acquire, after which the load reads that module's
  // generation or a later one (a seq_cst load is a dmb on every call on ARMv7).
  size_t generation = atomic_load_explicit(&__libc_tls_generation_copy, memory_order_relaxed);
  if (__predict_true(generation == dtv->generation)) {
    void* mod_ptr = dtv->modules[__tls_module_id_to_idx(ti->module_id)];
    if (__predict_true(mod_ptr != nullptr)) {
      return static_cast<char*>(mod_ptr) + ti->offset;
    }
  }

  return tls_get_addr_slow_path(ti);
}

// The thread's dynamic TLS blocks and DTVs. Signals are blocked and the thread runs no more
// code that uses dynamic TLS.
void __free_dynamic_tls(bionic_tcb* tcb) {
  TlsModules& modules = __libc_shared_globals()->tls_modules;

  TlsDtv* dtv = __get_tcb_dtv(tcb);
  if (dtv->generation == kTlsGenerationNone) {
    // The thread never allocated a DTV.
    return;
  }

  ScopedWriteLock locker(&modules.rwlock);

  for (size_t i = 0; i < dtv->count; ++i) {
    if (i < modules.module_count && modules.module_table[i].static_offset != SIZE_MAX) {
      continue;
    }
    g_tls_allocator.free(dtv->modules[i]);
  }

  // The DTVs it replaced, down to the empty one.
  while (dtv->generation != kTlsGenerationNone) {
    TlsDtv* next = dtv->next;
    g_tls_allocator.free(dtv);
    dtv = next;
  }

  __init_tcb_dtv(tcb);
}
