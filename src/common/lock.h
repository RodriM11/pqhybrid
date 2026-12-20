/* SPDX-License-Identifier: Apache-2.0 */

/* Statically initialised locks, selected at build time by PQH_THREADS (docs/DESIGN.md, section
 * 11.1): a POSIX mutex, or a C11 atomic spin lock when no threads library is used. They protect
 * short, rare critical sections (initialisation, logging configuration), so spinning is
 * acceptable in the C11 variant. Internal; not installed. */

#ifndef PQH_COMMON_LOCK_H
#define PQH_COMMON_LOCK_H

#include "internal.h"

#if defined(PQH_THREADS_PTHREAD)
#include <pthread.h>

typedef pthread_mutex_t pqh_lock;
#define PQH_LOCK_INIT PTHREAD_MUTEX_INITIALIZER

/**
 * Acquires a lock, blocking until it is held.
 *
 * @param lock the lock
 * @return 1 once the lock is held, 0 if it could not be acquired.
 */
static inline int pqh_lock_acquire(pqh_lock *lock) {
    return pthread_mutex_lock(lock) == 0;
}

/**
 * Releases a lock.
 *
 * @param lock a lock held by the caller
 */
static inline void pqh_lock_release(pqh_lock *lock) {
    pthread_mutex_unlock(lock);
}
#elif defined(PQH_THREADS_C11)
#if defined(__STDC_NO_ATOMICS__)
#error "PQH_THREADS=c11 requires C11 atomics"
#endif
#include <stdatomic.h>

typedef atomic_flag pqh_lock;
#define PQH_LOCK_INIT ATOMIC_FLAG_INIT

/**
 * Acquires a lock, spinning until it is held.
 *
 * @param lock the lock
 * @return 1, once the lock is held.
 */
static inline int pqh_lock_acquire(pqh_lock *lock) {
    while (atomic_flag_test_and_set_explicit(lock, memory_order_acquire)) {
    }
    return 1;
}

/**
 * Releases a lock.
 *
 * @param lock a lock held by the caller
 */
static inline void pqh_lock_release(pqh_lock *lock) {
    atomic_flag_clear_explicit(lock, memory_order_release);
}
#else
#error "no synchronisation selected (PQH_THREADS)"
#endif

#endif /* PQH_COMMON_LOCK_H */
