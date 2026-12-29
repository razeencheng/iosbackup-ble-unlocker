#include "fuse_nvs.h"

#include <string.h>

#include "crypto_split.h"
#include "json_lite.h"

void fuse_record_init(fuse_record_t *rec)
{
    memset(rec, 0, sizeof(*rec));
    rec->magic = IOSBK_FUSE_MAGIC;
    fuse_record_seal(rec);
}

void fuse_record_seal(fuse_record_t *rec)
{
    rec->magic = IOSBK_FUSE_MAGIC;
    rec->crc32 = iosbk_crc32((const uint8_t *)rec, sizeof(*rec) - sizeof(rec->crc32));
}

bool fuse_record_valid(const fuse_record_t *rec)
{
    if (!rec || rec->magic != IOSBK_FUSE_MAGIC) return false;
    uint32_t expected = iosbk_crc32((const uint8_t *)rec, sizeof(*rec) - sizeof(rec->crc32));
    return rec->crc32 == expected;
}

static void fuse_fail_closed(fuse_state_t *fs)
{
    fuse_record_init(&fs->rec);
    fs->rec.fail_count = IOSBK_FUSE_MAX;
    fs->rec.latched = 1;
    fuse_record_seal(&fs->rec);
    fs->storage_fault = true;
}

void fuse_state_init(fuse_state_t *fs, fuse_storage_ops_t ops, bool provisioned)
{
    memset(fs, 0, sizeof(*fs));
    fs->ops = ops;
    fuse_record_t loaded;
    memset(&loaded, 0, sizeof(loaded));

    fuse_load_status_t st = ops.load ? ops.load(&loaded, ops.ctx) : FUSE_LOAD_NOT_FOUND;
    if (st == FUSE_LOAD_OK) {
        if (fuse_record_valid(&loaded)) {
            fs->rec = loaded;
            /* Enforce fail-closed consistency: fail_count >= 2 implies latched. */
            if (fs->rec.fail_count >= IOSBK_FUSE_MAX) {
                fs->rec.latched = 1;
                fuse_record_seal(&fs->rec);
            }
            fs->storage_fault = false;
            return;
        }
        st = FUSE_LOAD_CORRUPT;
    }

    if (st == FUSE_LOAD_NOT_FOUND && !provisioned) {
        /* Fresh unprovisioned device: clean 0/2 state. */
        fuse_record_init(&fs->rec);
        fs->storage_fault = false;
        return;
    }

    /* Missing record on a provisioned device, CRC corruption, or I/O error -> FAIL CLOSED. */
    fuse_fail_closed(fs);
}

bool fuse_state_has_storage_fault(const fuse_state_t *fs)
{
    return fs && fs->storage_fault;
}

bool fuse_state_is_locked(const fuse_state_t *fs)
{
    return !fs || fs->storage_fault || (fs->rec.latched != 0) || (fs->rec.fail_count >= IOSBK_FUSE_MAX);
}

uint8_t fuse_state_count(const fuse_state_t *fs)
{
    return fs ? fs->rec.fail_count : IOSBK_FUSE_MAX;
}

bool fuse_state_is_duplicate_job(const fuse_state_t *fs, const char *job_id)
{
    if (!fs || !job_id || job_id[0] == '\0') return false;
    if (fs->rec.pending_job_id[0] == '\0') return false;
    return strncmp(fs->rec.pending_job_id, job_id, IOSBK_JOB_ID_MAX) == 0;
}

bool fuse_state_strike_and_commit(fuse_state_t *fs, const char *job_id)
{
    if (!fs) return false;
    fuse_record_t next = fs->rec;
    if (next.fail_count < 255) {
        next.fail_count++;
    }
    if (next.fail_count >= IOSBK_FUSE_MAX) {
        next.latched = 1;
    }
    memset(next.pending_job_id, 0, sizeof(next.pending_job_id));
    if (job_id) {
        strncpy(next.pending_job_id, job_id, IOSBK_JOB_ID_MAX);
        next.pending_job_id[IOSBK_JOB_ID_MAX] = '\0';
    }
    fuse_record_seal(&next);

    if (!fs->ops.commit || !fs->ops.commit(&next, fs->ops.ctx)) {
        return false;
    }
    fs->rec = next;
    return true;
}

bool fuse_state_confirm(fuse_state_t *fs, const char *job_id)
{
    if (!fs) return false;
    /* Invariant: once latched or in storage fault, confirmed MUST NEVER clear the fuse. */
    if (fs->storage_fault || fs->rec.latched != 0 || fs->rec.fail_count >= IOSBK_FUSE_MAX) {
        return true;
    }
    /* Late confirmation for a different job_id is an idempotent no-op (preserve current strike). */
    if (fs->rec.pending_job_id[0] != '\0' && job_id && job_id[0] != '\0' &&
        strncmp(fs->rec.pending_job_id, job_id, IOSBK_JOB_ID_MAX) != 0) {
        return true;
    }
    if (fs->rec.fail_count == 0 && fs->rec.pending_job_id[0] == '\0') {
        return true;
    }
    fuse_record_t next = fs->rec;
    next.fail_count = 0;
    next.latched = 0;
    memset(next.pending_job_id, 0, sizeof(next.pending_job_id));
    fuse_record_seal(&next);
    if (!fs->ops.commit || !fs->ops.commit(&next, fs->ops.ctx)) {
        return false;
    }
    fs->rec = next;
    return true;
}

bool fuse_state_physical_reset(fuse_state_t *fs)
{
    if (!fs) return false;
    fuse_record_t next;
    fuse_record_init(&next);
    if (!fs->ops.commit || !fs->ops.commit(&next, fs->ops.ctx)) {
        return false;
    }
    fs->rec = next;
    fs->storage_fault = false;
    return true;
}

/* --- 4-Slot Monotonic RAM Challenge Store --- */
void challenge_store_init(challenge_store_t *cs)
{
    memset(cs, 0, sizeof(*cs));
}

bool challenge_store_issue(challenge_store_t *cs, const uint8_t rand16[IOSBK_CHALLENGE_RAW_LEN],
                           int64_t now_us, char out_b64[32])
{
    if (!cs || !rand16 || !out_b64) return false;
    size_t b64_len = 0;
    if (!iosbk_b64_encode(rand16, IOSBK_CHALLENGE_RAW_LEN, out_b64, 32, &b64_len)) {
        return false;
    }
    uint8_t idx = cs->next_idx % IOSBK_CHALLENGE_SLOTS;
    cs->next_idx = (uint8_t)((idx + 1) % IOSBK_CHALLENGE_SLOTS);
    memcpy(cs->slots[idx].raw, rand16, IOSBK_CHALLENGE_RAW_LEN);
    cs->slots[idx].issued_us = now_us;
    cs->slots[idx].active = true;
    return true;
}

bool challenge_store_consume(challenge_store_t *cs, const char *challenge_b64, int64_t now_us)
{
    if (!cs || !challenge_b64) return false;
    uint8_t decoded[IOSBK_CHALLENGE_RAW_LEN];
    size_t dec_len = 0;
    if (!iosbk_b64_decode_strict(challenge_b64, strlen(challenge_b64),
                                 decoded, sizeof(decoded), &dec_len) ||
        dec_len != IOSBK_CHALLENGE_RAW_LEN) {
        return false;
    }

    int found = -1;
    for (int i = 0; i < IOSBK_CHALLENGE_SLOTS; i++) {
        if (!cs->slots[i].active) continue;
        int64_t age = now_us - cs->slots[i].issued_us;
        if (age < 0 || age > IOSBK_CHALLENGE_TTL_US) {
            iosbk_zeroize(cs->slots[i].raw, IOSBK_CHALLENGE_RAW_LEN);
            cs->slots[i].active = false;
            continue;
        }
        if (iosbk_ct_equal(cs->slots[i].raw, decoded, IOSBK_CHALLENGE_RAW_LEN)) {
            found = i;
        }
    }
    iosbk_zeroize(decoded, sizeof(decoded));

    if (found < 0) return false;
    /* Single-use atomic burn. */
    iosbk_zeroize(cs->slots[found].raw, IOSBK_CHALLENGE_RAW_LEN);
    cs->slots[found].active = false;
    return true;
}

/* --- Distinct Physical BOOT Gate vs Provisioning Session Gate --- */
void serial_gate_init(serial_gate_t *g)
{
    if (!g) return;
    g->physical_expires_us = 0;
    g->session_expires_us = 0;
}

void serial_gate_open_physical(serial_gate_t *g, int64_t now_us, uint32_t duration_sec)
{
    if (!g) return;
    g->physical_expires_us = now_us + (int64_t)duration_sec * 1000000LL;
}

void serial_gate_open_session(serial_gate_t *g, int64_t now_us, uint32_t duration_sec)
{
    if (!g) return;
    g->session_expires_us = now_us + (int64_t)duration_sec * 1000000LL;
}

bool serial_gate_is_physically_open(const serial_gate_t *g, int64_t now_us)
{
    if (!g) return false;
    return (g->physical_expires_us > 0) && (now_us < g->physical_expires_us);
}

bool serial_gate_is_session_open(const serial_gate_t *g, bool provisioned, int64_t now_us)
{
    if (!provisioned) return true;
    if (serial_gate_is_physically_open(g, now_us)) return true;
    if (!g) return false;
    return (g->session_expires_us > 0) && (now_us < g->session_expires_us);
}

bool serial_gate_is_open(const serial_gate_t *g, bool provisioned, int64_t now_us)
{
    if (!provisioned) return true;
    return serial_gate_is_physically_open(g, now_us);
}

uint32_t serial_gate_physical_remaining_sec(const serial_gate_t *g, int64_t now_us)
{
    if (!g || g->physical_expires_us <= now_us) return 0;
    return (uint32_t)((g->physical_expires_us - now_us + 999999LL) / 1000000LL);
}

uint32_t serial_gate_remaining_sec(const serial_gate_t *g, int64_t now_us)
{
    if (!g) return 0;
    int64_t best = g->physical_expires_us > g->session_expires_us
                       ? g->physical_expires_us
                       : g->session_expires_us;
    if (best <= now_us) return 0;
    return (uint32_t)((best - now_us + 999999LL) / 1000000LL);
}

/* --- Strict 8-Step Unlock Execution Engine --- */
unlock_result_t unlock_core_execute(const prov_cfg_blob_t *cfg,
                                    const prov_sec_blob_t *sec,
                                    const uint8_t *hmac_secondary, size_t hmac_secondary_len,
                                    fuse_state_t *fuse,
                                    challenge_store_t *challenges,
                                    const unlock_ble_ops_t *ble_ops,
                                    const unlock_http_req_t *req,
                                    unlock_http_resp_t *resp)
{
    if (!resp) return UNLOCK_RES_BAD_REQUEST;
    memset(resp, 0, sizeof(*resp));
    if (!cfg || !(cfg->flags & 1U) || !sec) {
        return UNLOCK_RES_NOT_PROVISIONED;
    }
    resp->fuse_count = fuse_state_count(fuse);
    resp->fuse_locked = fuse_state_is_locked(fuse);

    /* Step 1: Constant-time Standard Webhooks v1.0.0 HMAC verification */
    if (!iosbk_verify_webhook_sig(req->msg_id, req->ts_str,
                                  req->raw_body, req->raw_body_len,
                                  req->sig_header,
                                  sec->hmac_primary, sec->hmac_primary_len,
                                  hmac_secondary, hmac_secondary_len)) {
        return UNLOCK_RES_INVALID_SIGNATURE;
    }

    const char *body = (const char *)req->raw_body;
    size_t blen = req->raw_body_len;

    /* Step 2: Consume single-use monotonic Challenge nonce (15s TTL) */
    char challenge[48];
    if (!json_get_string(body, blen, "challenge", challenge, sizeof(challenge))) {
        return UNLOCK_RES_CHALLENGE_EXPIRED;
    }
    if (!challenge_store_consume(challenges, challenge, req->now_us)) {
        return UNLOCK_RES_CHALLENGE_EXPIRED;
    }

    /* Step 3: Parse & verify event, protocol_version, device_id_hash, key_id, job_id */
    char event[32], dev_hash[80], key_id[40], job_id[64];
    int64_t proto_ver = 0;
    if (!json_get_string(body, blen, "event", event, sizeof(event)) ||
        strcmp(event, "auth.request") != 0 ||
        !json_get_int(body, blen, "protocol_version", &proto_ver) ||
        proto_ver != IOSBK_PROTOCOL_VERSION ||
        !json_get_string(body, blen, "device_id_hash", dev_hash, sizeof(dev_hash)) ||
        !json_get_string(body, blen, "key_id", key_id, sizeof(key_id)) ||
        !json_get_string(body, blen, "job_id", job_id, sizeof(job_id)) ||
        job_id[0] == '\0' || strlen(job_id) > IOSBK_JOB_ID_MAX) {
        return UNLOCK_RES_BAD_REQUEST;
    }

    if (strcmp(dev_hash, cfg->device_id_hash) != 0) {
        return UNLOCK_RES_DEVICE_MISMATCH;
    }
    if (strcmp(key_id, cfg->key_id) != 0) {
        return UNLOCK_RES_KEY_NOT_FOUND;
    }

    /* Step 4: Check 2-strike hardware fuse (423 Locked) BEFORE job_id dedup (409) */
    if (fuse_state_is_locked(fuse)) {
        resp->fuse_count = fuse_state_count(fuse);
        resp->fuse_locked = true;
        return UNLOCK_RES_FUSE_LOCKED;
    }
    if (fuse_state_is_duplicate_job(fuse, job_id)) {
        return UNLOCK_RES_ALREADY_PROCESSED;
    }

    /* Step 5: Parse X-IOSBK-Auth-Share header (caller holds op mutex) */
    uint8_t share_b[IOSBK_SHARE_LEN];
    if (!iosbk_parse_auth_share(req->share_header, share_b)) {
        return UNLOCK_RES_BAD_REQUEST;
    }

    /* Step 6: Split-Knowledge HKDF-SHA256 + AES-256-GCM 64B decrypt & zeroize keys immediately */
    uint8_t dek[IOSBK_DEK_LEN];
    bool dek_ok = iosbk_derive_dek(sec->share_a, share_b, sec->salt,
                                   cfg->device_id_hash, cfg->key_id, dek);
    iosbk_zeroize(share_b, sizeof(share_b));
    if (!dek_ok) {
        iosbk_zeroize(dek, sizeof(dek));
        return UNLOCK_RES_SHARE_MISMATCH;
    }

    char passcode[64];
    size_t passcode_len = 0;
    iosbk_passcode_mode_t mode = (iosbk_passcode_mode_t)cfg->passcode_mode;
    bool open_ok = iosbk_open_passcode64(dek, sec->nonce, sec->ciphertext, sec->tag,
                                         cfg->device_id_hash, mode, cfg->key_id,
                                         passcode, &passcode_len);
    iosbk_zeroize(dek, sizeof(dek));
    if (!open_ok) {
        iosbk_zeroize(passcode, sizeof(passcode));
        return UNLOCK_RES_SHARE_MISMATCH;
    }

    /* Step 7: BLE encryption gate BEFORE touching fuse_count (502 ble_not_ready, 0 fuse bump) */
    if (!ble_ops || !ble_ops->wait_ble_ready || !ble_ops->wait_ble_ready(ble_ops->ctx)) {
        iosbk_zeroize(passcode, sizeof(passcode));
        return UNLOCK_RES_BLE_NOT_READY;
    }

    /* Step 8: NVS-First atomic commit BEFORE first HID keystroke! */
    if (!fuse_state_strike_and_commit(fuse, job_id)) {
        iosbk_zeroize(passcode, sizeof(passcode));
        return UNLOCK_RES_NVS_COMMIT_FAILED;
    }

    resp->fuse_count = fuse_state_count(fuse);
    resp->fuse_locked = fuse_state_is_locked(fuse);
    strncpy(resp->job_id, job_id, IOSBK_JOB_ID_MAX);
    resp->job_id[IOSBK_JOB_ID_MAX] = '\0';

    /* Emit HID keystrokes, then IMMEDIATELY zeroize plaintext passcode in RAM. */
    uint16_t settle_ms = cfg->wake_settle_ms ? cfg->wake_settle_ms : IOSBK_WAKE_SETTLE_DEF_MS;
    bool typed = ble_ops->type_passcode &&
                 ble_ops->type_passcode(passcode, passcode_len, mode, settle_ms, ble_ops->ctx);
    iosbk_zeroize(passcode, sizeof(passcode));

    if (!typed) {
        resp->keystrokes_sent = false;
        return UNLOCK_RES_BLE_LOST_MID_TYPING;
    }

    resp->keystrokes_sent = true;
    return UNLOCK_RES_OK;
}
