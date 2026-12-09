/*
 * QNX 8.0 Neutrino Sensor Hub IPC Server
 * Demonstrates name_attach(), MsgReceive(), MsgReply(), slog2f(), and TraceEvent().
 */

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <sys/trace.h>

#include "sensor_ipc.h"

static volatile sig_atomic_t g_running = 1;
static slog2_buffer_t g_slog_buf = NULL;

static void on_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static int init_slog2_logger(void) {
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "sensor_hub";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "sensor_hub";
    cfg.buffer_config[0].num_pages = 2;

    if (slog2_register(&cfg, &g_slog_buf, 0) == -1) {
        perror("slog2_register");
        return -1;
    }
    return 0;
}

static int configure_realtime_fifo(int prio) {
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = prio;
    return pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
}

int main(void) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    if (init_slog2_logger() != 0) {
        return EXIT_FAILURE;
    }

    if (configure_realtime_fifo(32) != 0) {
        slog2f(g_slog_buf, 100, SLOG2_WARNING,
               "Could not set SCHED_FIFO prio=32 (run with PROCMGR_AID_PRIORITY)");
    }

    name_attach_t *attach = name_attach(NULL, SENSOR_HUB_ATTACH_NAME, 0);
    if (attach == NULL) {
        slog2f(g_slog_buf, 101, SLOG2_CRITICAL,
               "name_attach(%s) failed: errno=%d", SENSOR_HUB_ATTACH_NAME, errno);
        return EXIT_FAILURE;
    }

    slog2f(g_slog_buf, 100, SLOG2_INFO,
           "QNX 8.0 sensor_server initialized chid=%d name=/dev/name/local/%s",
           attach->chid, SENSOR_HUB_ATTACH_NAME);

    sensor_msg_t msg;
    struct _msg_info info;

    while (g_running) {
        int rcvid = MsgReceive(attach->chid, &msg, sizeof(msg), &info);
        if (rcvid == -1) {
            if (errno == EINTR) {
                continue;
            }
            slog2f(g_slog_buf, 102, SLOG2_ERROR, "MsgReceive failed: errno=%d", errno);
            break;
        }

        if (rcvid == 0) {
            /* Asynchronous QNX pulse received */
            switch (msg.pulse.code) {
            case _PULSE_CODE_DISCONNECT:
                ConnectDetach(msg.pulse.scoid);
                break;
            case PULSE_CODE_HEARTBEAT:
                TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, TRACE_USR_DEADLINE_TICK, "heartbeat_pulse");
                break;
            case PULSE_CODE_ACTUATE:
                slog2f(g_slog_buf, 103, SLOG2_INFO,
                       "Actuation pulse received value=%d", msg.pulse.value.sival_int);
                break;
            default:
                break;
            }
            continue;
        }

        uint64_t rx_ns = mono_ns();

        if (msg.type == MSG_TYPE_SENSOR_SAMPLE) {
            sensor_rep_t rep;
            memset(&rep, 0, sizeof(rep));
            rep.status = EOK;
            rep.seq = msg.req.seq;
            rep.server_rx_ns = rx_ns;
            rep.brake_cmd_pct = (msg.req.lidar_mm < 1500) ? 85 : 0;
            rep.server_tx_ns = mono_ns();

            if (MsgReply(rcvid, EOK, &rep, sizeof(rep)) == -1) {
                slog2f(g_slog_buf, 104, SLOG2_ERROR,
                       "MsgReply failed seq=%u errno=%d", msg.req.seq, errno);
            }
        } else if (msg.type == MSG_TYPE_HEALTH_PING) {
            int ok = 1;
            MsgReply(rcvid, EOK, &ok, sizeof(ok));
        } else {
            MsgError(rcvid, ENOSYS);
        }
    }

    name_detach(attach, 0);
    slog2f(g_slog_buf, 105, SLOG2_INFO, "QNX 8.0 sensor_server shutdown cleanly");
    return EXIT_SUCCESS;
}
