/*
 * QNX 8.0 Periodic Real-Time Sensor Client
 * Runs a 5 ms SCHED_FIFO control loop sending synchronous MsgSend() frames
 * and asynchronous MsgSendPulse() actuation commands to sensor_server.
 */

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <sys/trace.h>

#include "sensor_ipc.h"

#define LOOP_PERIOD_NS      5000000ULL  /* 5.0 ms (200 Hz) */
#define IPC_BUDGET_US       250ULL
#define TOTAL_ITERATIONS    24

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

int main(void) {
    slog2_buffer_set_config_t cfg;
    slog2_buffer_t log_buf = NULL;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "lidar_ctrl";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "lidar_ctrl";
    cfg.buffer_config[0].num_pages = 2;
    slog2_register(&cfg, &log_buf, 0);

    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = 45;
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    int coid = name_open(SENSOR_HUB_ATTACH_NAME, 0);
    if (coid == -1) {
        slog2f(log_buf, 200, SLOG2_CRITICAL,
               "name_open(%s) failed: errno=%d", SENSOR_HUB_ATTACH_NAME, errno);
        return EXIT_FAILURE;
    }

    slog2f(log_buf, 201, SLOG2_INFO,
           "SCHED_FIFO control loop started prio=45 period=5000us");

    struct timespec next_wake;
    clock_gettime(CLOCK_MONOTONIC, &next_wake);

    for (uint32_t seq = 1; seq <= TOTAL_ITERATIONS; ++seq) {
        TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, TRACE_USR_DEADLINE_TICK, "lidar_tick");

        sensor_req_t req;
        sensor_rep_t rep;
        memset(&req, 0, sizeof(req));
        req.type = MSG_TYPE_SENSOR_SAMPLE;
        req.sensor_id = 1;
        req.seq = seq;
        req.send_ns = mono_ns();
        req.lidar_mm = (seq % 8 == 0) ? 1120 : 4800;
        req.imu_mrad = 12;

        uint64_t t0 = mono_ns();
        if (MsgSend(coid, &req, sizeof(req), &rep, sizeof(rep)) == -1) {
            slog2f(log_buf, 202, SLOG2_ERROR,
                   "MsgSend failed seq=%u errno=%d", seq, errno);
            break;
        }
        uint64_t rtt_us = (mono_ns() - t0) / 1000ULL;

        if (rtt_us > IPC_BUDGET_US) {
            TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, TRACE_USR_IPC_OVER_BUDGET, "ipc_overrun");
            slog2f(log_buf, 302, SLOG2_ERROR,
                   "IPC MsgSend exceeded budget seq=%u rtt_us=%llu budget_us=%llu",
                   seq, (unsigned long long)rtt_us, (unsigned long long)IPC_BUDGET_US);
        }

        if (rep.brake_cmd_pct > 0) {
            MsgSendPulse(coid, 45, PULSE_CODE_ACTUATE, rep.brake_cmd_pct);
        }

        /* Advance absolute wakeup time to prevent cumulative drift */
        next_wake.tv_nsec += (long)LOOP_PERIOD_NS;
        while (next_wake.tv_nsec >= 1000000000L) {
            next_wake.tv_nsec -= 1000000000L;
            next_wake.tv_sec += 1;
        }
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next_wake, NULL);
    }

    name_close(coid);
    slog2f(log_buf, 205, SLOG2_INFO, "Periodic sensor client finished cleanly");
    return EXIT_SUCCESS;
}
