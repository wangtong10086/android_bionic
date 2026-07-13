/*
 * Copyright (C) 2017 The Android Open Source Project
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

#include <sys/system_properties.h>

#include <async_safe/CHECK.h>
#include <system_properties/prop_area.h>
#include <system_properties/system_properties.h>

#include <errno.h>
#include <pthread.h>
#include <string.h>

#include "private/bionic_defs.h"

static SystemProperties system_properties;
static_assert(__is_trivially_constructible(SystemProperties),
              "System Properties must be trivially constructable");

namespace {

constexpr size_t kAppCompatMaxOverrides = 48;
constexpr size_t kAppCompatMaxName = 128;

struct AppCompatOverride {
  char name[kAppCompatMaxName];
  char value[PROP_VALUE_MAX];
};

AppCompatOverride app_compat_overrides[kAppCompatMaxOverrides];
atomic_uint_least32_t app_compat_override_count = ATOMIC_VAR_INIT(0);
pthread_mutex_t app_compat_override_lock = PTHREAD_MUTEX_INITIALIZER;

bool IsAllowedAppCompatProperty(const char* name) {
  static constexpr const char* kProductPrefix = "ro.product.";
  static constexpr const char* kProductPartitions[] = {"system", "system_ext", "product"};
  static constexpr const char* kProductFields[] = {
      "brand", "manufacturer", "model", "device", "name"};
  if (strncmp(name, kProductPrefix, strlen(kProductPrefix)) == 0) {
    const char* remainder = name + strlen(kProductPrefix);
    for (const char* field : kProductFields) {
      if (strcmp(remainder, field) == 0) return true;
    }
    for (const char* partition : kProductPartitions) {
      size_t partition_length = strlen(partition);
      if (strncmp(remainder, partition, partition_length) != 0
          || remainder[partition_length] != '.') {
        continue;
      }
      const char* field_name = remainder + partition_length + 1;
      for (const char* field : kProductFields) {
        if (strcmp(field_name, field) == 0) return true;
      }
    }
    return false;
  }
  static constexpr const char* kAllowedBuildProperties[] = {
      "ro.build.id",
      "ro.build.display.id",
      "ro.build.version.incremental",
      "ro.build.fingerprint",
      "ro.system.build.fingerprint",
      "ro.system_ext.build.fingerprint",
      "ro.product.build.fingerprint",
      "ro.build.type",
      "ro.build.tags",
      "ro.build.product",
      "ro.build.flavor",
  };
  for (const char* allowed : kAllowedBuildProperties) {
    if (strcmp(name, allowed) == 0) return true;
  }
  return false;
}

const char* FindAppCompatOverride(const char* name) {
  uint32_t count = atomic_load_explicit(&app_compat_override_count, memory_order_acquire);
  for (uint32_t index = 0; index < count; index++) {
    if (strcmp(name, app_compat_overrides[index].name) == 0) {
      return app_compat_overrides[index].value;
    }
  }
  return nullptr;
}

}  // namespace

// Process-local compatibility identity installed by the framework only after it
// validates the current package signer. This deliberately cannot override boot,
// attestation, security-patch, SDK or Verified Boot properties.
extern "C" int __system_property_set_app_compat(const char* name, const char* value) {
  if (name == nullptr || value == nullptr || !IsAllowedAppCompatProperty(name)) return -EPERM;
  size_t name_length = strlen(name);
  size_t value_length = strlen(value);
  if (name_length == 0 || name_length >= kAppCompatMaxName || value_length >= PROP_VALUE_MAX) {
    return -E2BIG;
  }

  pthread_mutex_lock(&app_compat_override_lock);
  uint32_t count = atomic_load_explicit(&app_compat_override_count, memory_order_relaxed);
  for (uint32_t index = 0; index < count; index++) {
    if (strcmp(name, app_compat_overrides[index].name) == 0) {
      int result = strcmp(value, app_compat_overrides[index].value) == 0 ? 0 : -EEXIST;
      pthread_mutex_unlock(&app_compat_override_lock);
      return result;
    }
  }
  if (count >= kAppCompatMaxOverrides) {
    pthread_mutex_unlock(&app_compat_override_lock);
    return -ENOSPC;
  }
  memcpy(app_compat_overrides[count].name, name, name_length + 1);
  memcpy(app_compat_overrides[count].value, value, value_length + 1);
  atomic_store_explicit(&app_compat_override_count, count + 1, memory_order_release);
  pthread_mutex_unlock(&app_compat_override_lock);
  return 0;
}

// This is public because it was exposed in the NDK. As of 2017-01, ~60 apps reference this symbol.
// It is set to nullptr and never modified.
__BIONIC_WEAK_VARIABLE_FOR_NATIVE_BRIDGE
prop_area* __system_property_area__ = nullptr;

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_properties_init() {
  return system_properties.Init(PROP_DIRNAME) ? 0 : -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_set_filename(const char*) {
  return -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_area_init() {
  bool fsetxattr_fail = false;
  return system_properties.AreaInit(PROP_DIRNAME, &fsetxattr_fail) && !fsetxattr_fail ? 0 : -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_area_serial() {
  return system_properties.AreaSerial();
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
const prop_info* __system_property_find(const char* name) {
  return system_properties.Find(name);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_read(const prop_info* pi, char* name, char* value) {
  int length = system_properties.Read(pi, name, value);
  // The deprecated API may receive a null name buffer and truncates names at
  // PROP_NAME_MAX. Use the property area's full immutable name for matching.
  const char* override = FindAppCompatOverride(pi->name);
  if (override == nullptr) return length;
  length = static_cast<int>(strlen(override));
  memcpy(value, override, length + 1);
  return length;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
void __system_property_read_callback(const prop_info* pi,
                                     void (*callback)(void* cookie, const char* name,
                                                      const char* value, uint32_t serial),
                                     void* cookie) {
  struct CallbackState {
    void (*callback_fn)(void* cookie, const char* name, const char* value, uint32_t serial);
    void* cookie;
  } state{callback, cookie};
  return system_properties.ReadCallback(
      pi,
      [](void* opaque, const char* name, const char* value, uint32_t serial) {
        auto* state = static_cast<CallbackState*>(opaque);
        const char* override = FindAppCompatOverride(name);
        state->callback_fn(state->cookie, name, override == nullptr ? value : override, serial);
      },
      &state);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_get(const char* name, char* value) {
  const char* override = FindAppCompatOverride(name);
  if (override != nullptr) {
    int length = static_cast<int>(strlen(override));
    memcpy(value, override, length + 1);
    return length;
  }
  return system_properties.Get(name, value);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_update(prop_info* pi, const char* value, unsigned int len) {
  return system_properties.Update(pi, value, len);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_add(const char* name, unsigned int namelen, const char* value,
                          unsigned int valuelen) {
  return system_properties.Add(name, namelen, value, valuelen);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_serial(const prop_info* pi) {
  // N.B. a previous version of this function was much heavier-weight
  // and enforced acquire semantics, so give our load here acquire
  // semantics just in case somebody depends on
  // __system_property_serial enforcing memory order, e.g., in case
  // someone spins on the result of this function changing before
  // loading some value.
  return atomic_load_explicit(&pi->serial, memory_order_acquire);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_wait_any(uint32_t old_serial) {
  return system_properties.WaitAny(old_serial);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
bool __system_property_wait(const prop_info* pi, uint32_t old_serial, uint32_t* new_serial_ptr,
                            const timespec* relative_timeout) {
  return system_properties.Wait(pi, old_serial, new_serial_ptr, relative_timeout);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
const prop_info* __system_property_find_nth(unsigned n) {
  return system_properties.FindNth(n);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_foreach(void (*propfn)(const prop_info* pi, void* cookie), void* cookie) {
  return system_properties.Foreach(propfn, cookie);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_properties_zygote_reload(void) {
  CHECK(getpid() == gettid());
  return system_properties.Reload(false) ? 0 : -1;
}
