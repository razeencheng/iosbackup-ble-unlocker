#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "app_types.h"

/* --- Fuse record helpers (52-byte CRC32-protected atomic struct) --- */
void fuse_record_init(fuse_record_t *rec);
bool fuse_record_valid(const fuse_record_t *rec);
void fuse_record_seal(fuse_record_t *rec);

/* Explicit storage load outcome so corruption/IO errors fail closed instead of looking fresh. */
typedef enum {
    FUSE_LOAD_OK = 0,
    FUSE_LOAD_NOT_FOUND = 1,
    FUSE_LOAD_CORRUPT = 2,
    FUSE_LOAD_IO_ERROR = 3,
} fuse_load_status_t;

typedef struct {
    fuse_load_status_t (*load)(fuse_record_t *out, void *ctx);
    bool (*commit)(const fuse_record_t *rec, void *ctx);
    void *ctx;
} fuse_storage_ops_t;

typedef struct {
    fuse_record_t rec;
    fuse_storage_ops_t ops;
    bool storage_fault;
} fuse_state_t;

/* provisioned=true causes missing/corrupt/unreadable fuse record to fail closed (latched=1). */
void fuse_state_init(fuse_state_t *fs, fuse_storage_ops_t ops, bool provisioned);
bool fuse_state_has_storage_fault(const fuse_state_t *fs);
bool fuse_state_is_locked(const fuse_state_t *fs);
uint8_t fuse_state_count(const fuse_state_t *fs);
bool fuse_state_is_duplicate_job(const fuse_state_t *fs, const char *job_id);

/*
 * Atomically increment fail_count (and set latched=1 when >= 2) and commit to NVS.
 * Returns false if commit fails (caller MUST emit 0 keystrokes and return HTTP 500).
 */
bool fuse_state_strike_and_commit(fuse_state_t *fs, const char *job_id);

/*
 * Reset fail_count=0 ONLY when NOT permanently latched (latched == 0) AND job_id matches
 * pending_job_id (when both are non-empty). Stale/late job_ids are idempotent no-ops.
 */
bool fuse_state_confirm(fuse_state_t *fs, const char *job_id);

/* Physical BOOT 2.5-5.9s or physically gated serial fuse.reset: clears fail_count, latched, storage_fault. */
bool fuse_state_physical_reset(fuse_state_t *fs);

/* --- 4-slot RAM monotonic-clock single-use Challenge table (15s TTL) --- */
typedef struct {
    uint8_t raw[IOSBK_CHALLENGE_RAW_LEN];
    int64_t issued_us;
    bool    active;
} challenge_slot_t;

typedef struct {
    challenge_slot_t slots[IOSBK_CHALLENGE_SLOTS];
    uint8_t          next_idx;
} challenge_store_t;

void challenge_store_init(challenge_store_t *cs);
bool challenge_store_issue(challenge_store_t *cs, const uint8_t rand16[IOSBK_CHALLENGE_RAW_LEN],
                           int64_t now_us, char out_b64[32]);
bool challenge_store_consume(challenge_store_t *cs, const char *challenge_b64, int64_t now_us);

/* --- Distinct Physical BOOT Gate vs Post-Provisioning Pairing Session Gate --- */
typedef struct {
    int64_t physical_expires_us; /* Opened ONLY by debounced physical BOOT button */
    int64_t session_expires_us;  /* Opened ONLY by provision.apply for Step 3 ble.pair_window */
} serial_gate_t;

void serial_gate_init(serial_gate_t *g);
void serial_gate_open_physical(serial_gate_t *g, int64_t now_us, uint32_t duration_sec);
void serial_gate_open_session(serial_gate_t *g, int64_t now_us, uint32_t duration_sec);
bool serial_gate_is_physically_open(const serial_gate_t *g, int64_t now_us);
bool serial_gate_is_session_open(const serial_gate_t *g, bool provisioned, int64_t now_us);
bool serial_gate_is_open(const serial_gate_t *g, bool provisioned, int64_t now_us);
uint32_t serial_gate_remaining_sec(const serial_gate_t *g, int64_t now_us);
uint32_t serial_gate_physical_remaining_sec(const serial_gate_t *g, int64_t now_us);

/* --- Strict 8-Step Unlock Core Engine (testable on host & firmware) --- */
typedef enum {
    UNLOCK_RES_OK                   = 200,
    UNLOCK_RES_BAD_REQUEST          = 400,
    UNLOCK_RES_INVALID_SIGNATURE    = 401,
    UNLOCK_RES_CHALLENGE_EXPIRED    = 4010,
    UNLOCK_RES_DEVICE_MISMATCH      = 403,
    UNLOCK_RES_SHARE_MISMATCH       = 4030,
    UNLOCK_RES_NOT_PROVISIONED      = 404,
    UNLOCK_RES_KEY_NOT_FOUND        = 4040,
    UNLOCK_RES_ALREADY_PROCESSED    = 409,
    UNLOCK_RES_BUSY                 = 4090,
    UNLOCK_RES_FUSE_LOCKED          = 423,
    UNLOCK_RES_NVS_COMMIT_FAILED    = 500,
    UNLOCK_RES_BLE_NOT_READY        = 502,
    UNLOCK_RES_BLE_LOST_MID_TYPING  = 5020,
} unlock_result_t;

typedef struct {
    bool (*wait_ble_ready)(void *ctx);
    bool (*type_passcode)(const char *passcode, size_t len, iosbk_passcode_mode_t mode,
                          uint16_t wake_settle_ms, void *ctx);
    void *ctx;
} unlock_ble_ops_t;

typedef struct {
    const char    *msg_id;
    const char    *ts_str;
    const char    *sig_header;
    const char    *share_header;
    const uint8_t *raw_body;
    size_t         raw_body_len;
    int64_t        now_us;
} unlock_http_req_t;

typedef struct {
    char    job_id[IOSBK_JOB_ID_MAX + 1];
    uint8_t fuse_count;
    bool    fuse_locked;
    bool    keystrokes_sent;
} unlock_http_resp_t;

unlock_result_t unlock_core_execute(const prov_cfg_blob_t *cfg,
                                    const prov_sec_blob_t *sec,
                                    const uint8_t *hmac_secondary, size_t hmac_secondary_len,
                                    fuse_state_t *fuse,
                                    challenge_store_t *challenges,
                                    const unlock_ble_ops_t *ble_ops,
                                    const unlock_http_req_t *req,
                                    unlock_http_resp_t *resp);
