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

/*
 * libc_init_dynamic.c
 *
 * This source files provides two important functions for dynamic
 * executables:
 *
 * - a C runtime initializer (__libc_preinit), which is called by
 *   the dynamic linker when libc.so is loaded. This happens before
 *   any other initializer (e.g. static C++ constructors in other
 *   shared libraries the program depends on).
 *
 * - a program launch function (__libc_init), which is called after
 *   all dynamic linking has been performed. Technically, it is called
 *   from arch-$ARCH/bionic/crtbegin_dynamic.S which is itself called
 *   by the dynamic linker after all libraries have been loaded and
 *   initialized.
 */

#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <elf.h>
#include <link.h>
#include <sys/auxv.h>

#include <async_safe/log.h>

#include "libc_init_common.h"

#include "private/bionic_globals.h"
#include "private/bionic_ssp.h"
#include "private/bionic_elf_tls.h"
#include "private/bionic_tls.h"
#include "private/KernelArgumentBlock.h"

extern "C" {
  extern void netdClientInit(void);
  extern int __cxa_atexit(void (*)(void *), void *, void *);
};

// The executable's .fini_array, from its DT_FINI_ARRAY. crtbegin's -1 and
// crtend's 0 entries only delimit it if every input's entries sit between the
// two; lld appends the objects that LTO generates after all regular inputs.
static void (**g_exe_fini_array)();
static size_t g_exe_fini_array_count;

static void find_exe_fini_array() {
  const ElfW(Phdr)* phdr = reinterpret_cast<const ElfW(Phdr)*>(getauxval(AT_PHDR));
  size_t phnum = getauxval(AT_PHNUM);
  ElfW(Addr) bias = 0;
  const ElfW(Phdr)* dynamic = nullptr;
  for (size_t i = 0; i < phnum; ++i) {
    if (phdr[i].p_type == PT_PHDR) {
      bias = reinterpret_cast<ElfW(Addr)>(phdr) - phdr[i].p_vaddr;
    } else if (phdr[i].p_type == PT_DYNAMIC) {
      dynamic = &phdr[i];
    }
  }
  if (dynamic == nullptr) {
    return;
  }
  for (const ElfW(Dyn)* d = reinterpret_cast<const ElfW(Dyn)*>(bias + dynamic->p_vaddr);
       d->d_tag != DT_NULL; ++d) {
    if (d->d_tag == DT_FINI_ARRAY) {
      g_exe_fini_array = reinterpret_cast<void (**)()>(bias + d->d_un.d_ptr);
    } else if (d->d_tag == DT_FINI_ARRAYSZ) {
      g_exe_fini_array_count = d->d_un.d_val / sizeof(ElfW(Addr));
    }
  }
}

// Destructors run in reverse order; crtbegin's -1 and crtend's 0 are skipped.
static void call_exe_fini_array(void*) {
  for (size_t i = g_exe_fini_array_count; i > 0; --i) {
    void (*f)() = g_exe_fini_array[i - 1];
    if (f != nullptr && reinterpret_cast<uintptr_t>(f) != static_cast<uintptr_t>(-1)) {
      f();
    }
  }
}

// The linker's, from the KernelArgumentBlock.
static libc_shared_globals* g_shared_globals;

libc_shared_globals* __libc_shared_globals() {
  return g_shared_globals;
}

// We need a helper function for __libc_preinit because compiling with LTO may
// inline functions requiring a stack protector check, but __stack_chk_guard is
// not initialized at the start of __libc_preinit. __libc_preinit_impl will run
// after __stack_chk_guard is initialized and therefore can safely have a stack
// protector.
__attribute__((noinline))
static void __libc_preinit_impl(KernelArgumentBlock& args) {
  __libc_init_globals(args);
  __libc_init_common(args);

  // Hooks for various libraries to let them know that we're starting up.
  __libc_globals.mutate(__libc_init_malloc);
  netdClientInit();
}

// We flag the __libc_preinit function as a constructor to ensure
// that its address is listed in libc.so's .init_array section.
// This ensures that the function is called by the dynamic linker
// as soon as the shared library is loaded.
__attribute__((constructor)) static void __libc_preinit() {
  // Read the kernel argument block pointer from TLS.
  void** tls = __get_tls();
  KernelArgumentBlock** args_slot = &reinterpret_cast<KernelArgumentBlock**>(tls)[TLS_SLOT_BIONIC_PREINIT];
  KernelArgumentBlock* args = *args_slot;

  // Clear the slot so no other initializer sees its value.
  // __libc_init_common() will change the TLS area so the old one won't be accessible anyway.
  *args_slot = NULL;

  // The linker advances our copy of the TLS generation with its own from now on.
  g_shared_globals = args->shared_globals;
  if (g_shared_globals == nullptr) async_safe_fatal("libc.so started without the linker's globals");
  g_shared_globals->generation_libc_so = &__libc_tls_generation_copy;
  __libc_tls_generation_copy = atomic_load(&g_shared_globals->tls_modules.generation);

  // The linker has initialized its copy of the global stack_chk_guard, and filled in the main
  // thread's TLS slot with that value. Initialize the local global stack guard with its value.
  __stack_chk_guard = reinterpret_cast<uintptr_t>(tls[TLS_SLOT_STACK_GUARD]);

  __libc_preinit_impl(*args);
}

// This function is called from the executable's _start entry point
// (see arch-$ARCH/bionic/crtbegin_dynamic.S), which is itself
// called by the dynamic linker after it has loaded all shared
// libraries the executable depends on.
//
// Note that the dynamic linker has also run all constructors in the
// executable at this point.
__noreturn void __libc_init(void* raw_args,
                            void (*onexit)(void) __unused,
                            int (*slingshot)(int, char**, char**),
                            structors_array_t const * const structors) {

  KernelArgumentBlock args(raw_args);

  // Several Linux ABIs don't pass the onexit pointer, and the ones that
  // do never use it.  Therefore, we ignore it.

  // The executable may have its own destructors listed in its .fini_array
  // so we need to ensure that these are called when the program exits
  // normally.
  find_exe_fini_array();
  if (g_exe_fini_array != nullptr && g_exe_fini_array_count > 0) {
    __cxa_atexit(call_exe_fini_array, NULL, NULL);
  } else if (structors->fini_array) {
    __cxa_atexit(__libc_fini,structors->fini_array,NULL);
  }

  exit(slingshot(args.argc, args.argv, args.envp));
}

extern "C" uint32_t android_get_application_target_sdk_version();

uint32_t bionic_get_application_target_sdk_version() {
  return android_get_application_target_sdk_version();
}
