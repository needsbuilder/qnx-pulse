#ifndef QNX_PULSE_SENSOR_IPC_H
#define QNX_PULSE_SENSOR_IPC_H

#include <stdint.h>
#include <sys/neutrino.h>
#include <sys/iomsg.h>

#define SENSOR_HUB_ATTACH_NAME "qnx_pulse/sensor_hub"

/* Custom QNX message types (_IO_MAX + offset) */
#define MSG_TYPE_SENSOR_SAMPLE  (_IO_MAX + 1)
#define MSG_TYPE_HEALTH_PING    (_IO_MAX + 2)

/* Asynchronous QNX pulse codes (_PULSE_CODE_MINAVAIL + offset) */
#define PULSE_CODE_HEARTBEAT    (_PULSE_CODE_MINAVAIL + 1)
#define PULSE_CODE_ACTUATE      (_PULSE_CODE_MINAVAIL + 2)

/* User trace markers emitted to QNX tracelogger via TraceEvent() */
#define TRACE_USR_MUTEX_ACQUIRE 1
#define TRACE_USR_MUTEX_RELEASE 2
#define TRACE_USR_DEADLINE_TICK 3
#define TRACE_USR_IPC_OVER_BUDGET 4

typedef struct {
    struct _pulse hdr;
} sensor_pulse_t;

typedef struct {
    uint16_t type;
    uint16_t sensor_id;
    uint32_t seq;
    uint64_t send_ns;
    int32_t  lidar_mm;
    int32_t  imu_mrad;
} sensor_req_t;

typedef struct {
    int32_t  status;
    uint32_t seq;
    uint64_t server_rx_ns;
    uint64_t server_tx_ns;
    int32_t  brake_cmd_pct;
} sensor_rep_t;

typedef union {
    uint16_t       type;
    struct _pulse  pulse;
    sensor_req_t   req;
} sensor_msg_t;

#endif /* QNX_PULSE_SENSOR_IPC_H */
