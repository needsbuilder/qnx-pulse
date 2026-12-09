/*
 * QNX 8.0 Priority Inversion Reproducer and PTHREAD_PRIO_INHERIT Verification
 *
 * Launches three SCHED_FIFO threads pinned to CPU 0:
 *   - cal_worker_L (prio 14): holds shared calibration mutex
 *   - telemetry_M  (prio 28): CPU-bound compression burst that preempts L
 *   - lidar_ctrl_H (prio 45): high-priority control loop waiting on the mutex
 *
 * Run without flags to reproduce priority inversion (PTHREAD_PRIO_NONE).
 * Run with --prio-inherit to enable PTHREAD_PRIO_INHERIT and eliminate inversion.
 */

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <sys/syspage.h>
#include <sys/trace.h>

#include "sensor_ipc.h"

static pthread_mutex_t g_cal_mutex;
static slog2_buffer_t g_slog = NULL;
static volatile int g_low_holds_lock = 0;

static void pin_to_cpu0(void) {
    unsigned runmask = 0x1;
    ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)runmask);
}

static void busy_spin_us(uint64_t duration_us) {
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint64_t target_ns = duration_us * 1000ULL;
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        uint64_t elapsed = ((uint64_t)(now.tv_sec - start.tv_sec) * 1000000000ULL)
                         + (uint64_t)(now.tv_nsec - start.tv_nsec);
        if (elapsed >= target_ns) {
            break;
        }
    }
}

static void *low_worker(void *arg) {
    (void)arg;
    pin_to_cpu0();
    pthread_mutex_lock(&g_cal_mutex);
    TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, TRACE_USR_MUTEX_ACQUIRE, "mutex_0x0042_L");
    g_low_holds_lock = 1;
    busy_spin_us(500);
    g_low_holds_lock = 0;
    TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, TRACE_USR_MUTEX_RELEASE, "mutex_0x0042_L");
    pthread_mutex_unlock(&g_cal_mutex);
    return NULL;
}

static void *medium_preemptor(void *arg) {
    (void)arg;
    pin_to_cpu0();
    usleep(120);
    /* CPU-intensive compression burst that preempts cal_worker_L when PI is disabled */
    busy_spin_us(2600);
    return NULL;
}

static void *high_controller(void *arg) {
    int use_pi = *(int *)arg;
    pin_to_cpu0();
    while (!g_low_holds_lock) {
        usleep(50);
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_mutex_lock(&g_cal_mutex);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, TRACE_USR_MUTEX_ACQUIRE, "mutex_0x0042_H");

    uint64_t wait_us = (((uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL)
                      + (uint64_t)(t1.tv_nsec - t0.tv_nsec)) / 1000ULL;

    TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, TRACE_USR_MUTEX_RELEASE, "mutex_0x0042_H");
    pthread_mutex_unlock(&g_cal_mutex);

    slog2f(g_slog, 301, (wait_us > 1200) ? SLOG2_WARNING : SLOG2_INFO,
           "Mutex 0x0042 wait_us=%llu prio_inherit=%s",
           (unsigned long long)wait_us, use_pi ? "ON" : "OFF");
    printf("lidar_ctrl_H acquired mutex in %llu us (PTHREAD_PRIO_INHERIT=%s)\n",
           (unsigned long long)wait_us, use_pi ? "ON" : "OFF");
    return NULL;
}

static int spawn_fifo_thread(pthread_t *thr, int prio, void *(*fn)(void *), void *arg) {
    pthread_attr_t attr;
    struct sched_param sp;
    pthread_attr_init(&attr);
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr, SCHED_FIFO);
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = prio;
    pthread_attr_setschedparam(&attr, &sp);
    int rc = pthread_create(thr, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return rc;
}

int main(int argc, char **argv) {
    int use_pi = (argc > 1 && strcmp(argv[1], "--prio-inherit") == 0);

    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "lidar_ctrl";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "lidar_ctrl";
    cfg.buffer_config[0].num_pages = 2;
    slog2_register(&cfg, &g_slog, 0);

    pthread_mutexattr_t mattr;
    pthread_mutexattr_init(&mattr);
    pthread_mutexattr_setprotocol(&mattr, use_pi ? PTHREAD_PRIO_INHERIT : PTHREAD_PRIO_NONE);
    pthread_mutex_init(&g_cal_mutex, &mattr);
    pthread_mutexattr_destroy(&mattr);

    pthread_t th_l, th_m, th_h;
    spawn_fifo_thread(&th_l, 14, low_worker, NULL);
    spawn_fifo_thread(&th_m, 28, medium_preemptor, NULL);
    spawn_fifo_thread(&th_h, 45, high_controller, &use_pi);

    pthread_join(th_h, NULL);
    pthread_join(th_m, NULL);
    pthread_join(th_l, NULL);

    pthread_mutex_destroy(&g_cal_mutex);
    return EXIT_SUCCESS;
}
