/*
 * Copyright (C) 2008 The Android Open Source Project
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

#include <stdatomic.h>
#include <android/api-level.h>
#include <elf.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <sys/mman.h>

#include <async_safe/log.h>

#include "libc_init_common.h"
#include "pthread_internal.h"

#include "private/bionic_elf_tls.h"
#include "private/bionic_globals.h"
#include "private/bionic_page.h"
#include "private/bionic_tls.h"
#include "private/KernelArgumentBlock.h"

extern "C" int __cxa_atexit(void (*)(void *), void *, void *);

// The executable's structor arrays, as the linker bounds them. crtbegin's -1
// and crtend's 0 entries only delimit them if every input's entries sit
// between the two; lld appends the objects that LTO generates after all
// regular inputs, so their constructors would come after crtend's 0 (as
// upstream bionic does, use the linker's bounds and skip the markers).
typedef void (*structor_t)();
extern "C" {
extern structor_t __preinit_array_start[] __attribute__((visibility("hidden")));
extern structor_t __preinit_array_end[] __attribute__((visibility("hidden")));
extern structor_t __init_array_start[] __attribute__((visibility("hidden")));
extern structor_t __init_array_end[] __attribute__((visibility("hidden")));
extern structor_t __fini_array_start[] __attribute__((visibility("hidden")));
extern structor_t __fini_array_end[] __attribute__((visibility("hidden")));
}

static bool is_marker(structor_t f) {
  return f == nullptr || reinterpret_cast<uintptr_t>(f) == static_cast<uintptr_t>(-1);
}

static void call_array(structor_t* start, structor_t* end) {
  for (; start < end; ++start) {
    if (!is_marker(*start)) {
      (*start)();
    }
  }
}

// Destructors run in reverse order.
static void call_fini_array(void*) {
  for (structor_t* p = __fini_array_end; p > __fini_array_start;) {
    structor_t f = *--p;
    if (!is_marker(f)) {
      f();
    }
  }
}

static void apply_gnu_relro() {
  ElfW(Phdr)* phdr_start = reinterpret_cast<ElfW(Phdr)*>(getauxval(AT_PHDR));
  unsigned long int phdr_ct = getauxval(AT_PHNUM);

  for (ElfW(Phdr)* phdr = phdr_start; phdr < (phdr_start + phdr_ct); phdr++) {
    if (phdr->p_type != PT_GNU_RELRO) {
      continue;
    }

    ElfW(Addr) seg_page_start = PAGE_START(phdr->p_vaddr);
    ElfW(Addr) seg_page_end = PAGE_END(phdr->p_vaddr + phdr->p_memsz);

    // Check return value here? What do we do if we fail?
    mprotect(reinterpret_cast<void*>(seg_page_start), seg_page_end - seg_page_start, PROT_READ);
  }
}

// The program startup function __libc_init() defined here is
// used for static executables only (i.e. those that don't depend
// on shared libraries). It is called from arch-$ARCH/bionic/crtbegin_static.S
// which is directly invoked by the kernel when the program is launched.
//
// The 'structors' parameter contains pointers to various initializer
// arrays that must be run before the program's 'main' routine is launched.

// A static executable's (and the linker's) own: the linker passes its copy to libc.so.
static libc_shared_globals g_shared_globals;

libc_shared_globals* __libc_shared_globals() {
  return &g_shared_globals;
}

// A static executable's TLS segment: module 1, in static TLS.
static TlsModule g_exe_tls_module;

static void layout_static_tls(KernelArgumentBlock& args) {
  ElfW(Phdr)* phdr_start = reinterpret_cast<ElfW(Phdr)*>(getauxval(AT_PHDR));
  size_t phdr_ct = getauxval(AT_PHNUM);
  ElfW(Addr) load_bias = 0;
  for (size_t i = 0; i < phdr_ct; ++i) {
    if (phdr_start[i].p_type == PT_PHDR) {
      load_bias = reinterpret_cast<ElfW(Addr)>(phdr_start) - phdr_start[i].p_vaddr;
    }
  }

  StaticTlsLayout& layout = g_shared_globals.static_tls_layout;
  TlsSegment segment;
  if (__bionic_get_tls_segment(phdr_start, phdr_ct, load_bias, &segment)) {
    if (!__bionic_check_tls_alignment(&segment.alignment)) {
      async_safe_fatal("error: \"%s\": TLS segment alignment is not a power of 2: %zu",
                       args.argv[0], segment.alignment);
    }
    g_exe_tls_module.segment = segment;
    g_exe_tls_module.static_offset = layout.reserve_exe_segment_and_tcb(&segment, args.argv[0]);
    g_exe_tls_module.first_generation = kTlsGenerationFirst;
    // Any non-null value: the module is loaded.
    g_exe_tls_module.soinfo_ptr = &g_exe_tls_module;
    g_shared_globals.tls_modules.module_table = &g_exe_tls_module;
    g_shared_globals.tls_modules.module_count = 1;
  } else {
    layout.reserve_exe_segment_and_tcb(nullptr, args.argv[0]);
  }
  layout.finish_layout();
  __libc_tls_generation_copy = atomic_load(&g_shared_globals.tls_modules.generation);
}

__noreturn void __libc_init(void* raw_args,
                            void (*onexit)(void) __unused,
                            int (*slingshot)(int, char**, char**),
                            structors_array_t const * const structors) {
  KernelArgumentBlock args(raw_args);
  __libc_init_main_thread(args);
  layout_static_tls(args);
  __libc_init_main_thread_final();

  // Initializing the globals requires TLS to be available for errno.
  __init_tcb_stack_guard(__get_bionic_tcb());
  __libc_init_globals(args);

  __libc_init_AT_SECURE(args);
  __libc_init_common(args);

  apply_gnu_relro();

  // Several Linux ABIs don't pass the onexit pointer, and the ones that
  // do never use it.  Therefore, we ignore it.

  // structors (crtbegin's markers) is unused: see call_array.
  (void)structors;
  call_array(__preinit_array_start, __preinit_array_end);
  call_array(__init_array_start, __init_array_end);

  // The executable may have its own destructors listed in its .fini_array
  // so we need to ensure that these are called when the program exits
  // normally.
  if (__fini_array_end > __fini_array_start) {
    __cxa_atexit(call_fini_array, NULL, NULL);
  }

  exit(slingshot(args.argc, args.argv, args.envp));
}

uint32_t bionic_get_application_target_sdk_version() {
  return __ANDROID_API__;
}
