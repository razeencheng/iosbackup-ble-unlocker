#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "app_types.h"
#include "ble_policy.h"
#include "btn_policy.h"
#include "crypto_split.h"
#include "fuse_nvs.h"
#include "hid_keymap.h"
#include "json_lite.h"
#include "unity_mini.h"

static char g_vec_json[8192];
static size_t g_vec_len = 0;

static void load_vectors_file(void)
{
    const char *paths[] = {
        "../../protocol_vectors.json",
        "protocol_vectors.json",
    };
    FILE *f = NULL;
    for (size_t i = 0; i < 2; i++) {
        f = fopen(paths[i], "rb");
        if (f) break;
    }
    if (!f) {
        fprintf(stderr, "FATAL: cannot open protocol_vectors.json\n");
        exit(2);
    }
    g_vec_len = fread(g_vec_json, 1, sizeof(g_vec_json) - 1, f);
    g_vec_json[g_vec_len] = '\0';
    fclose(f);
}

static bool hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    if (strlen(hex) != out_len * 2) return false;
    for (size_t i = 0; i < out_len; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return false;
        out[i] = (uint8_t)v;
    }
    return true;
}

/* =========================================================================
 * 1. Bit-Exact Protocol v1 Test Vector #1 (from shared protocol_vectors.json)
 * ========================================================================= */
static void test_protocol_vector1_crypto(void)
{
    const char *v1 = NULL;
    size_t v1_len = 0;
    TEST_ASSERT_TRUE(json_get_object(g_vec_json, g_vec_len, "vector_1", &v1, &v1_len));

    char dev_hash[80], key_id[40], mode_str[24], passcode[32];
    char sa_hex[80], sb_hex[80], salt_hex[80], nonce_hex[32], dek_hex[80];
    char want_ct_b64[128], want_tag_b64[48];

    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "device_id_hash", dev_hash, sizeof(dev_hash)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "key_id", key_id, sizeof(key_id)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "passcode_mode", mode_str, sizeof(mode_str)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "passcode", passcode, sizeof(passcode)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "share_a_hex", sa_hex, sizeof(sa_hex)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "share_b_hex", sb_hex, sizeof(sb_hex)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "salt_hex", salt_hex, sizeof(salt_hex)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "nonce_hex", nonce_hex, sizeof(nonce_hex)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "dek_hex", dek_hex, sizeof(dek_hex)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "ciphertext_b64", want_ct_b64, sizeof(want_ct_b64)));
    TEST_ASSERT_TRUE(json_get_string(v1, v1_len, "tag_b64", want_tag_b64, sizeof(want_tag_b64)));

    uint8_t sa[32], sb[32], salt[32], nonce[12], want_dek[32], got_dek[32];
    TEST_ASSERT_TRUE(hex_to_bytes(sa_hex, sa, 32));
    TEST_ASSERT_TRUE(hex_to_bytes(sb_hex, sb, 32));
    TEST_ASSERT_TRUE(hex_to_bytes(salt_hex, salt, 32));
    TEST_ASSERT_TRUE(hex_to_bytes(nonce_hex, nonce, 12));
    TEST_ASSERT_TRUE(hex_to_bytes(dek_hex, want_dek, 32));

    TEST_ASSERT_TRUE(iosbk_derive_dek(sa, sb, salt, dev_hash, key_id, got_dek));
    TEST_ASSERT_EQUAL_MEMORY(want_dek, got_dek, 32);

    iosbk_passcode_mode_t mode;
    TEST_ASSERT_TRUE(iosbk_passcode_mode_parse(mode_str, &mode));

    uint8_t ct[64], tag[16];
    TEST_ASSERT_TRUE(iosbk_seal_passcode64(got_dek, nonce, passcode, strlen(passcode),
                                           dev_hash, mode, key_id, ct, tag));

    char got_ct_b64[128], got_tag_b64[48];
    TEST_ASSERT_TRUE(iosbk_b64_encode(ct, 64, got_ct_b64, sizeof(got_ct_b64), NULL));
    TEST_ASSERT_TRUE(iosbk_b64_encode(tag, 16, got_tag_b64, sizeof(got_tag_b64), NULL));
    TEST_ASSERT_EQUAL_STRING(want_ct_b64, got_ct_b64);
    TEST_ASSERT_EQUAL_STRING(want_tag_b64, got_tag_b64);

    /* Open and verify roundtrip */
    char opened[64];
    size_t opened_len = 0;
    TEST_ASSERT_TRUE(iosbk_open_passcode64(got_dek, nonce, ct, tag, dev_hash, mode, key_id, opened, &opened_len));
    TEST_ASSERT_EQUAL_INT(6, opened_len);
    TEST_ASSERT_EQUAL_STRING("246810", opened);

    /* Tamper tag -> must fail */
    tag[0] ^= 0x01;
    TEST_ASSERT_FALSE(iosbk_open_passcode64(got_dek, nonce, ct, tag, dev_hash, mode, key_id, opened, &opened_len));
    tag[0] ^= 0x01;

    /* Wrong key_id (AAD mismatch) -> must fail */
    TEST_ASSERT_FALSE(iosbk_open_passcode64(got_dek, nonce, ct, tag, dev_hash, mode, "k2", opened, &opened_len));
}

static void test_fixed_64b_block_across_modes(void)
{
    uint8_t dek[32];
    uint8_t nonce[12];
    memset(dek, 0x42, sizeof(dek));
    memset(nonce, 0x11, sizeof(nonce));
    const char *hash = "sha256:c4f95092cdbff9b7535d3842db929eb711cf6d0f79643acca42dd91c56c75c72";

    uint8_t ct1[64], tag1[16], ct2[64], tag2[16], ct3[64], tag3[16];
    char out[64];
    size_t out_len = 0;

    TEST_ASSERT_TRUE(iosbk_seal_passcode64(dek, nonce, "1357", 4, hash, IOSBK_MODE_NUMERIC_4, "k1", ct1, tag1));
    TEST_ASSERT_TRUE(iosbk_open_passcode64(dek, nonce, ct1, tag1, hash, IOSBK_MODE_NUMERIC_4, "k1", out, &out_len));
    TEST_ASSERT_EQUAL_STRING("1357", out);

    TEST_ASSERT_TRUE(iosbk_seal_passcode64(dek, nonce, "246810", 6, hash, IOSBK_MODE_NUMERIC_6, "k1", ct2, tag2));
    TEST_ASSERT_TRUE(iosbk_open_passcode64(dek, nonce, ct2, tag2, hash, IOSBK_MODE_NUMERIC_6, "k1", out, &out_len));
    TEST_ASSERT_EQUAL_STRING("246810", out);

    TEST_ASSERT_TRUE(iosbk_seal_passcode64(dek, nonce, "Abc!@#1234567890", 16, hash, IOSBK_MODE_ALPHANUMERIC, "k1", ct3, tag3));
    TEST_ASSERT_TRUE(iosbk_open_passcode64(dek, nonce, ct3, tag3, hash, IOSBK_MODE_ALPHANUMERIC, "k1", out, &out_len));
    TEST_ASSERT_EQUAL_STRING("Abc!@#1234567890", out);
}

/* =========================================================================
 * 2. Standard Webhooks v1.0.0 Test Vectors A & B
 * ========================================================================= */
static void test_standard_webhooks_vectors(void)
{
    const char *names[2] = { "webhook_vector_a", "webhook_vector_b" };
    for (int i = 0; i < 2; i++) {
        const char *obj = NULL;
        size_t obj_len = 0;
        TEST_ASSERT_TRUE(json_get_object(g_vec_json, g_vec_len, names[i], &obj, &obj_len));

        char whsec[128], id[64], ts[32], raw_body[512], sig[128];
        TEST_ASSERT_TRUE(json_get_string(obj, obj_len, "whsec", whsec, sizeof(whsec)));
        TEST_ASSERT_TRUE(json_get_string(obj, obj_len, "webhook_id", id, sizeof(id)));
        TEST_ASSERT_TRUE(json_get_string(obj, obj_len, "webhook_timestamp", ts, sizeof(ts)));
        TEST_ASSERT_TRUE(json_get_string(obj, obj_len, "raw_body", raw_body, sizeof(raw_body)));
        TEST_ASSERT_TRUE(json_get_string(obj, obj_len, "webhook_signature", sig, sizeof(sig)));

        uint8_t key[64];
        size_t klen = 0;
        TEST_ASSERT_TRUE(iosbk_parse_whsec(whsec, key, sizeof(key), &klen));
        TEST_ASSERT_EQUAL_INT(32, klen);

        TEST_ASSERT_TRUE(iosbk_verify_webhook_sig(id, ts, (const uint8_t *)raw_body, strlen(raw_body),
                                                  sig, key, klen, NULL, 0));

        /* Dual-key rotation: signature space-separated with a decoy v1 first */
        char dual[256];
        snprintf(dual, sizeof(dual), "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= %s", sig);
        TEST_ASSERT_TRUE(iosbk_verify_webhook_sig(id, ts, (const uint8_t *)raw_body, strlen(raw_body),
                                                  dual, key, klen, NULL, 0));

        /* Tamper body -> must fail */
        raw_body[0] = 'X';
        TEST_ASSERT_FALSE(iosbk_verify_webhook_sig(id, ts, (const uint8_t *)raw_body, strlen(raw_body),
                                                   sig, key, klen, NULL, 0));
    }
}

/* =========================================================================
 * 3. 4-Slot Monotonic Challenge Store (Expiry, Replay, Eviction)
 * ========================================================================= */
static void test_challenge_store_4slot(void)
{
    challenge_store_t cs;
    challenge_store_init(&cs);

    char c[5][32];
    for (int i = 0; i < 4; i++) {
        uint8_t r[16];
        memset(r, (uint8_t)(0x10 + i), 16);
        TEST_ASSERT_TRUE(challenge_store_issue(&cs, r, 1000000LL + i * 1000LL, c[i]));
    }

    /* Consume slot 1 within 15s -> OK; replay -> FAIL */
    TEST_ASSERT_TRUE(challenge_store_consume(&cs, c[1], 10000000LL));
    TEST_ASSERT_FALSE(challenge_store_consume(&cs, c[1], 10000001LL));

    /* Slot 2 expired at > 15s -> FAIL */
    TEST_ASSERT_FALSE(challenge_store_consume(&cs, c[2], 1002000LL + IOSBK_CHALLENGE_TTL_US + 1));

    /* Issue 5th slot -> evicts slot 0 */
    uint8_t r5[16];
    memset(r5, 0x55, 16);
    TEST_ASSERT_TRUE(challenge_store_issue(&cs, r5, 2000000LL, c[4]));
    TEST_ASSERT_FALSE(challenge_store_consume(&cs, c[0], 2000100LL));
    TEST_ASSERT_TRUE(challenge_store_consume(&cs, c[4], 2000100LL));
}

/* =========================================================================
 * 4. Mocked Unlock Engine: NVS Commit Failure Injection, BLE Gate, Strike-2 Latch
 * ========================================================================= */
typedef struct {
    fuse_record_t persisted;
    bool has_persisted;
    bool fail_commit;
    fuse_load_status_t force_load_err;
} mock_nvs_t;

static fuse_load_status_t mock_nvs_load(fuse_record_t *out, void *ctx)
{
    mock_nvs_t *m = (mock_nvs_t *)ctx;
    if (m->force_load_err != FUSE_LOAD_OK) return m->force_load_err;
    if (!m->has_persisted) return FUSE_LOAD_NOT_FOUND;
    *out = m->persisted;
    return FUSE_LOAD_OK;
}

static bool mock_nvs_commit(const fuse_record_t *rec, void *ctx)
{
    mock_nvs_t *m = (mock_nvs_t *)ctx;
    if (m->fail_commit) return false;
    m->persisted = *rec;
    m->has_persisted = true;
    return true;
}

typedef struct {
    bool ble_ready;
    bool typing_succeeds;
    int keystroke_calls;
    char last_passcode[64];
} mock_ble_t;

static bool mock_ble_wait(void *ctx)
{
    return ((mock_ble_t *)ctx)->ble_ready;
}

static bool mock_ble_type(const char *pass, size_t len, iosbk_passcode_mode_t mode,
                          uint16_t settle, void *ctx)
{
    (void)mode;
    (void)settle;
    mock_ble_t *b = (mock_ble_t *)ctx;
    b->keystroke_calls++;
    memcpy(b->last_passcode, pass, len);
    b->last_passcode[len] = '\0';
    return b->typing_succeeds;
}

static void build_test_provision(prov_cfg_blob_t *cfg, prov_sec_blob_t *sec,
                                 char out_share_b_hdr[96])
{
    memset(cfg, 0, sizeof(*cfg));
    memset(sec, 0, sizeof(*sec));
    cfg->magic = IOSBK_CFG_MAGIC;
    cfg->version = 1;
    cfg->wake_settle_ms = 350;
    cfg->passcode_mode = IOSBK_MODE_NUMERIC_6;
    cfg->flags = 1;
    strcpy(cfg->wifi_ssid, "TestNet");
    strcpy(cfg->device_id_hash, "sha256:c4f95092cdbff9b7535d3842db929eb711cf6d0f79643acca42dd91c56c75c72");
    strcpy(cfg->key_id, "k1");
    strcpy(cfg->ble_name, "KeyPad-Test");

    TEST_ASSERT_TRUE(hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", sec->share_a, 32));
    TEST_ASSERT_TRUE(hex_to_bytes("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf", sec->salt, 32));
    TEST_ASSERT_TRUE(hex_to_bytes("c0c1c2c3c4c5c6c7c8c9cacb", sec->nonce, 12));

    size_t l = 0;
    TEST_ASSERT_TRUE(iosbk_b64_decode_strict("5BMCnPMzjprucU/oNlSa87GwEOm4ZQ9OMmTumI59Y67pd96+cA8PM5d33/JZSKkjEpWGkjzBzJPRveOt+ywlbQ==",
                                             88, sec->ciphertext, 64, &l));
    TEST_ASSERT_TRUE(iosbk_b64_decode_strict("+6HVOUuhmqcMixbMUZu5SQ==", 24, sec->tag, 16, &l));
    TEST_ASSERT_TRUE(iosbk_parse_whsec("whsec_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=",
                                       sec->hmac_primary, 32, &l));
    sec->hmac_primary_len = (uint8_t)l;
    memcpy(sec->ble_passkey, "482915", 6);
    strcpy(out_share_b_hdr, "v1,ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=");
}

static void sign_body(const prov_sec_blob_t *sec, const char *id, const char *ts,
                      const char *body, char out_sig[96])
{
    uint8_t msg[1024];
    int n = snprintf((char *)msg, sizeof(msg), "%s.%s.%s", id, ts, body);
    uint8_t mac[32];
    iosbk_hmac_sha256(sec->hmac_primary, sec->hmac_primary_len, msg, (size_t)n, mac);
    char b64[64];
    iosbk_b64_encode(mac, 32, b64, sizeof(b64), NULL);
    snprintf(out_sig, 96, "v1,%s", b64);
}

static unlock_result_t run_unlock_helper(const prov_cfg_blob_t *cfg, const prov_sec_blob_t *sec,
                                         const char *share_hdr, fuse_state_t *fuse,
                                         challenge_store_t *cs, mock_ble_t *mble,
                                         const char *job_id, int64_t now_us, uint8_t chal_seed,
                                         unlock_http_resp_t *resp)
{
    uint8_t r[16];
    memset(r, chal_seed, 16);
    char ch_b64[32];
    challenge_store_issue(cs, r, now_us, ch_b64);

    char body[512];
    snprintf(body, sizeof(body),
             "{\"event\":\"auth.request\",\"protocol_version\":1,\"challenge\":\"%s\","
             "\"job_id\":\"%s\",\"device_id_hash\":\"%s\",\"key_id\":\"k1\","
             "\"trigger_mode\":\"automatic\",\"authorization_timeout_sec\":300}",
             ch_b64, job_id, cfg->device_id_hash);

    char sig[96];
    sign_body(sec, "msg_test_01", "1798256400", body, sig);

    unlock_ble_ops_t bops = { .wait_ble_ready = mock_ble_wait, .type_passcode = mock_ble_type, .ctx = mble };
    unlock_http_req_t req = {
        .msg_id = "msg_test_01",
        .ts_str = "1798256400",
        .sig_header = sig,
        .share_header = share_hdr,
        .raw_body = (const uint8_t *)body,
        .raw_body_len = strlen(body),
        .now_us = now_us + 500000LL,
    };
    return unlock_core_execute(cfg, sec, NULL, 0, fuse, cs, &bops, &req, resp);
}

static void test_nvs_commit_failure_emits_zero_keys(void)
{
    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    char share_hdr[96];
    build_test_provision(&cfg, &sec, share_hdr);

    mock_nvs_t mnvs = { .fail_commit = true };
    fuse_state_t fuse;
    fuse_state_init(&fuse, (fuse_storage_ops_t){ mock_nvs_load, mock_nvs_commit, &mnvs }, false);

    challenge_store_t cs;
    challenge_store_init(&cs);
    mock_ble_t mble = { .ble_ready = true, .typing_succeeds = true };
    unlock_http_resp_t resp;

    unlock_result_t r = run_unlock_helper(&cfg, &sec, share_hdr, &fuse, &cs, &mble, "job-fail-nvs", 1000000LL, 0xA1, &resp);
    TEST_ASSERT_EQUAL_INT(UNLOCK_RES_NVS_COMMIT_FAILED, r);
    TEST_ASSERT_EQUAL_INT(0, mble.keystroke_calls);
    TEST_ASSERT_EQUAL_INT(0, fuse_state_count(&fuse));
}

static void test_ble_not_ready_returns_502_no_fuse_bump(void)
{
    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    char share_hdr[96];
    build_test_provision(&cfg, &sec, share_hdr);

    mock_nvs_t mnvs = {0};
    fuse_state_t fuse;
    fuse_state_init(&fuse, (fuse_storage_ops_t){ mock_nvs_load, mock_nvs_commit, &mnvs }, false);

    challenge_store_t cs;
    challenge_store_init(&cs);
    mock_ble_t mble = { .ble_ready = false, .typing_succeeds = true };
    unlock_http_resp_t resp;

    unlock_result_t r = run_unlock_helper(&cfg, &sec, share_hdr, &fuse, &cs, &mble, "job-ble-off", 2000000LL, 0xB1, &resp);
    TEST_ASSERT_EQUAL_INT(UNLOCK_RES_BLE_NOT_READY, r);
    TEST_ASSERT_EQUAL_INT(0, mble.keystroke_calls);
    TEST_ASSERT_EQUAL_INT(0, fuse_state_count(&fuse));
    TEST_ASSERT_FALSE(fuse_state_is_locked(&fuse));
}

static void test_strike2_latch_reboot_and_physical_reset(void)
{
    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    char share_hdr[96];
    build_test_provision(&cfg, &sec, share_hdr);

    mock_nvs_t mnvs = {0};
    fuse_state_t fuse;
    fuse_state_init(&fuse, (fuse_storage_ops_t){ mock_nvs_load, mock_nvs_commit, &mnvs }, false);
    challenge_store_t cs;
    challenge_store_init(&cs);
    mock_ble_t mble = { .ble_ready = true, .typing_succeeds = true };
    unlock_http_resp_t resp;

    /* Normal unlock -> fuse 0 -> 1, late confirm for wrong job_id is a no-op, matching job_id resets -> 0 */
    TEST_ASSERT_EQUAL_INT(UNLOCK_RES_OK, run_unlock_helper(&cfg, &sec, share_hdr, &fuse, &cs, &mble, "job-1", 1000000LL, 0xC1, &resp));
    TEST_ASSERT_EQUAL_STRING("246810", mble.last_passcode);
    TEST_ASSERT_EQUAL_INT(1, fuse_state_count(&fuse));
    TEST_ASSERT_FALSE(fuse_state_is_locked(&fuse));
    TEST_ASSERT_TRUE(fuse_state_confirm(&fuse, "job-stale-0"));
    TEST_ASSERT_EQUAL_INT(1, fuse_state_count(&fuse));
    TEST_ASSERT_TRUE(fuse_state_confirm(&fuse, "job-1"));
    TEST_ASSERT_EQUAL_INT(0, fuse_state_count(&fuse));

    /* Strike 1 (unconfirmed) */
    TEST_ASSERT_EQUAL_INT(UNLOCK_RES_OK, run_unlock_helper(&cfg, &sec, share_hdr, &fuse, &cs, &mble, "job-2", 2000000LL, 0xC2, &resp));
    TEST_ASSERT_EQUAL_INT(1, fuse_state_count(&fuse));

    /* Duplicate job_id while NOT locked -> 409 already_processed, 0 extra keystrokes */
    int calls_before = mble.keystroke_calls;
    TEST_ASSERT_EQUAL_INT(UNLOCK_RES_ALREADY_PROCESSED, run_unlock_helper(&cfg, &sec, share_hdr, &fuse, &cs, &mble, "job-2", 2500000LL, 0xC3, &resp));
    TEST_ASSERT_EQUAL_INT(calls_before, mble.keystroke_calls);

    /* Strike 2 -> latched=1 immediately before keystrokes */
    TEST_ASSERT_EQUAL_INT(UNLOCK_RES_OK, run_unlock_helper(&cfg, &sec, share_hdr, &fuse, &cs, &mble, "job-3", 3000000LL, 0xC4, &resp));
    TEST_ASSERT_EQUAL_INT(2, fuse_state_count(&fuse));
    TEST_ASSERT_TRUE(fuse_state_is_locked(&fuse));

    /* Once latched, confirmed MUST NEVER clear fuse! */
    TEST_ASSERT_TRUE(fuse_state_confirm(&fuse, "job-3"));
    TEST_ASSERT_EQUAL_INT(2, fuse_state_count(&fuse));
    TEST_ASSERT_TRUE(fuse_state_is_locked(&fuse));

    /* Once locked, even retrying the SAME job_id MUST return 423 Locked (not 409) with 0 keystrokes */
    calls_before = mble.keystroke_calls;
    TEST_ASSERT_EQUAL_INT(UNLOCK_RES_FUSE_LOCKED, run_unlock_helper(&cfg, &sec, share_hdr, &fuse, &cs, &mble, "job-3", 3500000LL, 0xC6, &resp));
    TEST_ASSERT_EQUAL_INT(calls_before, mble.keystroke_calls);

    /* Subsequent new job unlock -> 423 Locked, 0 keystrokes */
    TEST_ASSERT_EQUAL_INT(UNLOCK_RES_FUSE_LOCKED, run_unlock_helper(&cfg, &sec, share_hdr, &fuse, &cs, &mble, "job-4", 4000000LL, 0xC5, &resp));
    TEST_ASSERT_EQUAL_INT(calls_before, mble.keystroke_calls);

    /* Simulated power-cycle reboot: reload from NVS -> STILL locked! */
    fuse_state_t fuse_reboot;
    fuse_state_init(&fuse_reboot, (fuse_storage_ops_t){ mock_nvs_load, mock_nvs_commit, &mnvs }, true);
    TEST_ASSERT_EQUAL_INT(2, fuse_state_count(&fuse_reboot));
    TEST_ASSERT_TRUE(fuse_state_is_locked(&fuse_reboot));

    /* Physical BOOT 2.5-5.9s reset -> restores 0/2 */
    TEST_ASSERT_TRUE(fuse_state_physical_reset(&fuse_reboot));
    TEST_ASSERT_EQUAL_INT(0, fuse_state_count(&fuse_reboot));
    TEST_ASSERT_FALSE(fuse_state_is_locked(&fuse_reboot));
}

static void test_fuse_storage_fault_fails_closed(void)
{
    /* Missing fuse record on a provisioned board -> FAIL CLOSED */
    mock_nvs_t mnvs_missing = {0};
    fuse_state_t fs1;
    fuse_state_init(&fs1, (fuse_storage_ops_t){ mock_nvs_load, mock_nvs_commit, &mnvs_missing }, true);
    TEST_ASSERT_TRUE(fuse_state_has_storage_fault(&fs1));
    TEST_ASSERT_TRUE(fuse_state_is_locked(&fs1));
    TEST_ASSERT_EQUAL_INT(2, fuse_state_count(&fs1));
    /* confirmed MUST NOT clear a storage-fault lock */
    TEST_ASSERT_TRUE(fuse_state_confirm(&fs1, "any-job"));
    TEST_ASSERT_TRUE(fuse_state_is_locked(&fs1));
    /* Physical BOOT reset writes fresh CRC record & recovers cleanly */
    TEST_ASSERT_TRUE(fuse_state_physical_reset(&fs1));
    TEST_ASSERT_FALSE(fuse_state_has_storage_fault(&fs1));
    TEST_ASSERT_FALSE(fuse_state_is_locked(&fs1));
    TEST_ASSERT_EQUAL_INT(0, fuse_state_count(&fs1));

    /* Corrupt CRC on loaded record -> FAIL CLOSED even if unprovisioned */
    mock_nvs_t mnvs_corrupt = {0};
    fuse_record_init(&mnvs_corrupt.persisted);
    mnvs_corrupt.persisted.crc32 ^= 0xDEADBEEFU;
    mnvs_corrupt.has_persisted = true;
    fuse_state_t fs2;
    fuse_state_init(&fs2, (fuse_storage_ops_t){ mock_nvs_load, mock_nvs_commit, &mnvs_corrupt }, false);
    TEST_ASSERT_TRUE(fuse_state_has_storage_fault(&fs2));
    TEST_ASSERT_TRUE(fuse_state_is_locked(&fs2));

    /* I/O read error -> FAIL CLOSED */
    mock_nvs_t mnvs_io = { .force_load_err = FUSE_LOAD_IO_ERROR };
    fuse_state_t fs3;
    fuse_state_init(&fs3, (fuse_storage_ops_t){ mock_nvs_load, mock_nvs_commit, &mnvs_io }, true);
    TEST_ASSERT_TRUE(fuse_state_has_storage_fault(&fs3));
    TEST_ASSERT_TRUE(fuse_state_is_locked(&fs3));
}

/* =========================================================================
 * 5. HID Keymap & Descriptor Safety + 120s Serial Gate
 * ========================================================================= */
static void test_hid_keymap_and_descriptor(void)
{
    /* Report ID 0x01 Keyboard at top, NO Mouse (0x09, 0x02) anywhere */
    TEST_ASSERT_EQUAL_INT(0x05, iosbk_hid_report_map[0]);
    TEST_ASSERT_EQUAL_INT(0x01, iosbk_hid_report_map[1]);
    TEST_ASSERT_EQUAL_INT(0x09, iosbk_hid_report_map[2]);
    TEST_ASSERT_EQUAL_INT(0x06, iosbk_hid_report_map[3]);
    for (size_t i = 0; i + 1 < iosbk_hid_report_map_len; i++) {
        TEST_ASSERT_FALSE(iosbk_hid_report_map[i] == 0x09 && iosbk_hid_report_map[i + 1] == 0x02);
    }

    /* Enter key rules */
    TEST_ASSERT_FALSE(hid_keymap_needs_enter(IOSBK_MODE_NUMERIC_4));
    TEST_ASSERT_FALSE(hid_keymap_needs_enter(IOSBK_MODE_NUMERIC_6));
    TEST_ASSERT_TRUE(hid_keymap_needs_enter(IOSBK_MODE_NUMERIC_CUSTOM));
    TEST_ASSERT_TRUE(hid_keymap_needs_enter(IOSBK_MODE_ALPHANUMERIC));

    uint8_t mod = 0, usage = 0;
    TEST_ASSERT_TRUE(hid_keymap_lookup('0', &mod, &usage));
    TEST_ASSERT_EQUAL_INT(0, mod);
    TEST_ASSERT_EQUAL_INT(0x27, usage);

    TEST_ASSERT_TRUE(hid_keymap_lookup('1', &mod, &usage));
    TEST_ASSERT_EQUAL_INT(0, mod);
    TEST_ASSERT_EQUAL_INT(0x1E, usage);

    TEST_ASSERT_TRUE(hid_keymap_lookup('A', &mod, &usage));
    TEST_ASSERT_EQUAL_INT(HID_MOD_LEFT_SHIFT, mod);
    TEST_ASSERT_EQUAL_INT(0x04, usage);

    TEST_ASSERT_TRUE(hid_keymap_lookup('!', &mod, &usage));
    TEST_ASSERT_EQUAL_INT(HID_MOD_LEFT_SHIFT, mod);
    TEST_ASSERT_EQUAL_INT(0x1E, usage);

    TEST_ASSERT_FALSE(hid_keymap_lookup('\n', &mod, &usage));
}

static void test_serial_gate_120s(void)
{
    serial_gate_t g;
    serial_gate_init(&g);

    /* Unprovisioned: both gates open */
    TEST_ASSERT_TRUE(serial_gate_is_open(&g, false, 1000000LL));
    TEST_ASSERT_TRUE(serial_gate_is_session_open(&g, false, 1000000LL));
    /* Provisioned: both gates closed until opened */
    TEST_ASSERT_FALSE(serial_gate_is_open(&g, true, 1000000LL));
    TEST_ASSERT_FALSE(serial_gate_is_session_open(&g, true, 1000000LL));

    /* Session gate (post-provision.apply) ONLY opens session gate (Step 3 pairing), NOT physical BOOT gate! */
    serial_gate_open_session(&g, 5000000LL, IOSBK_SERIAL_GATE_SEC);
    TEST_ASSERT_TRUE(serial_gate_is_session_open(&g, true, 5000000LL));
    TEST_ASSERT_FALSE(serial_gate_is_physically_open(&g, 5000000LL));
    TEST_ASSERT_FALSE(serial_gate_is_open(&g, true, 5000000LL));
    TEST_ASSERT_EQUAL_INT(0, serial_gate_physical_remaining_sec(&g, 5000000LL));

    /* Physical BOOT button opens physical gate for 120s at t=10s */
    serial_gate_open_physical(&g, 10000000LL, IOSBK_SERIAL_GATE_SEC);
    TEST_ASSERT_TRUE(serial_gate_is_physically_open(&g, 10000000LL));
    TEST_ASSERT_TRUE(serial_gate_is_open(&g, true, 10000000LL));
    TEST_ASSERT_TRUE(serial_gate_is_open(&g, true, 129999999LL));
    TEST_ASSERT_EQUAL_INT(120, serial_gate_physical_remaining_sec(&g, 10000000LL));
    /* Expired at t=130s */
    TEST_ASSERT_FALSE(serial_gate_is_physically_open(&g, 130000000LL));
    TEST_ASSERT_FALSE(serial_gate_is_open(&g, true, 130000000LL));
    TEST_ASSERT_EQUAL_INT(0, serial_gate_physical_remaining_sec(&g, 130000000LL));
}

static void test_ble_reconnect_and_1to1_security_policy(void)
{
    /* Unbonded & outside pairing window: silent (do not advertise) */
    ble_adv_policy_t p0 = ble_policy_select_adv(false, 0);
    TEST_ASSERT_FALSE(p0.should_advertise);

    /* PAIRING_WINDOW: discoverable + expose name + no LL whitelist */
    ble_adv_policy_t p_pair = ble_policy_select_adv(true, 0);
    TEST_ASSERT_TRUE(p_pair.should_advertise);
    TEST_ASSERT_TRUE(p_pair.discoverable);
    TEST_ASSERT_TRUE(p_pair.include_name);
    TEST_ASSERT_FALSE(p_pair.use_whitelist);
    TEST_ASSERT_TRUE(ble_policy_allow_passkey_inject(true));
    TEST_ASSERT_TRUE(ble_policy_allow_repeat_pairing(true));

    /* BONDED_SILENT: non-discoverable, hidden name, NO LL whitelist (iOS RPA safe!) */
    ble_adv_policy_t p_bonded = ble_policy_select_adv(false, 1);
    TEST_ASSERT_TRUE(p_bonded.should_advertise);
    TEST_ASSERT_FALSE(p_bonded.discoverable);
    TEST_ASSERT_FALSE(p_bonded.include_name);
    TEST_ASSERT_FALSE(p_bonded.use_whitelist);
    TEST_ASSERT_FALSE(ble_policy_allow_passkey_inject(false));
    TEST_ASSERT_FALSE(ble_policy_allow_repeat_pairing(false));

    /* Post-encryption 1:1 identity & MITM verification */
    const uint8_t iphone_id[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    const uint8_t stranger_id[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};

    /* Matching bonded + MITM authenticated peer -> ACCEPT */
    TEST_ASSERT_TRUE(ble_policy_verify_encrypted_peer(
        false, true, true, true, true, 0, iphone_id, 0, iphone_id));

    /* Unauthenticated Just-Works link -> REJECT */
    TEST_ASSERT_FALSE(ble_policy_verify_encrypted_peer(
        false, true, false, true, true, 0, iphone_id, 0, iphone_id));

    /* Unbonded link -> REJECT */
    TEST_ASSERT_FALSE(ble_policy_verify_encrypted_peer(
        false, true, true, false, true, 0, iphone_id, 0, iphone_id));

    /* Different peer identity address outside pairing window -> REJECT */
    TEST_ASSERT_FALSE(ble_policy_verify_encrypted_peer(
        false, true, true, true, true, 0, stranger_id, 0, iphone_id));

    /* Inside pairing window: new MITM-authenticated bonded peer -> ACCEPT */
    TEST_ASSERT_TRUE(ble_policy_verify_encrypted_peer(
        true, true, true, true, false, 0, stranger_id, 0, NULL));
}

static void test_boot_button_ergonomic_thresholds(void)
{
    /* Debounce & short press (< 1.5s) */
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_NONE, btn_policy_classify_release(0));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_NONE, btn_policy_classify_release(49));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_STATUS_ECHO, btn_policy_classify_release(50));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_STATUS_ECHO, btn_policy_classify_release(1499));

    /* 1.0s anti-accidental dead zone (1.5s .. 2.49s) */
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_NONE, btn_policy_classify_release(1500));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_NONE, btn_policy_classify_release(2499));
    TEST_ASSERT_EQUAL_INT(BTN_PREVIEW_HOLDING, btn_policy_hold_preview(2499));

    /* Widened 3.5s fuse-reset + 120s serial gate window (2.5s .. 5.99s) */
    TEST_ASSERT_EQUAL_INT(BTN_PREVIEW_FUSE_RESET, btn_policy_hold_preview(2500));
    TEST_ASSERT_EQUAL_INT(BTN_PREVIEW_FUSE_RESET, btn_policy_hold_preview(5999));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_FUSE_RESET, btn_policy_classify_release(2500));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_FUSE_RESET, btn_policy_classify_release(3000));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_FUSE_RESET, btn_policy_classify_release(5200));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_FUSE_RESET, btn_policy_classify_release(5999));

    /* BLE re-pair window (6.0s .. 9.99s) */
    TEST_ASSERT_EQUAL_INT(BTN_PREVIEW_BLE_PAIR, btn_policy_hold_preview(6000));
    TEST_ASSERT_EQUAL_INT(BTN_PREVIEW_BLE_PAIR, btn_policy_hold_preview(9999));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_BLE_PAIR, btn_policy_classify_release(6000));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_BLE_PAIR, btn_policy_classify_release(9999));

    /* Factory wipe (>= 10.0s) */
    TEST_ASSERT_EQUAL_INT(BTN_PREVIEW_FACTORY_WIPE, btn_policy_hold_preview(10000));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_FACTORY_WIPE, btn_policy_classify_release(10000));
    TEST_ASSERT_EQUAL_INT(BTN_ACTION_FACTORY_WIPE, btn_policy_classify_release(15000));
}

static void test_json_escape_utf8(void)
{
    char out[96];
    const char *src = "解锁伴侣 \"A\\B\"\n";
    size_t n = json_escape_string(src, out, sizeof(out));
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_STRING("解锁伴侣 \\\"A\\\\B\\\"\\n", out);
}

int main(void)
{
    load_vectors_file();
    UNITY_BEGIN();
    RUN_TEST(test_protocol_vector1_crypto);
    RUN_TEST(test_fixed_64b_block_across_modes);
    RUN_TEST(test_standard_webhooks_vectors);
    RUN_TEST(test_challenge_store_4slot);
    RUN_TEST(test_nvs_commit_failure_emits_zero_keys);
    RUN_TEST(test_ble_not_ready_returns_502_no_fuse_bump);
    RUN_TEST(test_strike2_latch_reboot_and_physical_reset);
    RUN_TEST(test_fuse_storage_fault_fails_closed);
    RUN_TEST(test_hid_keymap_and_descriptor);
    RUN_TEST(test_serial_gate_120s);
    RUN_TEST(test_ble_reconnect_and_1to1_security_policy);
    RUN_TEST(test_boot_button_ergonomic_thresholds);
    RUN_TEST(test_json_escape_utf8);
    return UNITY_END();
}
