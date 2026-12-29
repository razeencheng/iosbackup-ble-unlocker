#pragma once

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal Unity-compatible C test runner macros for zero-dependency host execution. */
static int g_unity_tests_run = 0;
static int g_unity_tests_failed = 0;
static int g_unity_cur_failed = 0;

#define UNITY_BEGIN() do { g_unity_tests_run = 0; g_unity_tests_failed = 0; } while (0)
#define UNITY_END() (printf("\n-----------------------\n%d Tests %d Failures 0 Ignored\n%s\n", \
    g_unity_tests_run, g_unity_tests_failed, g_unity_tests_failed == 0 ? "OK" : "FAIL"), \
    g_unity_tests_failed)

#define RUN_TEST(fn) do { \
    g_unity_tests_run++; \
    g_unity_cur_failed = 0; \
    fn(); \
    if (g_unity_cur_failed) { \
        g_unity_tests_failed++; \
        printf("[FAIL] %s\n", #fn); \
    } else { \
        printf("[PASS] %s\n", #fn); \
    } \
} while (0)

#define TEST_ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        printf("  Assertion failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_unity_cur_failed = 1; \
        return; \
    } \
} while (0)

#define TEST_ASSERT_FALSE(cond) TEST_ASSERT_TRUE(!(cond))

#define TEST_ASSERT_EQUAL_INT(exp, act) do { \
    long long _e = (long long)(exp); \
    long long _a = (long long)(act); \
    if (_e != _a) { \
        printf("  Expected %lld was %lld at %s:%d\n", _e, _a, __FILE__, __LINE__); \
        g_unity_cur_failed = 1; \
        return; \
    } \
} while (0)

#define TEST_ASSERT_EQUAL_STRING(exp, act) do { \
    if (strcmp((exp), (act)) != 0) { \
        printf("  Expected \"%s\" was \"%s\" at %s:%d\n", (exp), (act), __FILE__, __LINE__); \
        g_unity_cur_failed = 1; \
        return; \
    } \
} while (0)

#define TEST_ASSERT_EQUAL_MEMORY(exp, act, len) do { \
    if (memcmp((exp), (act), (len)) != 0) { \
        printf("  Memory mismatch (%zu bytes) at %s:%d\n", (size_t)(len), __FILE__, __LINE__); \
        g_unity_cur_failed = 1; \
        return; \
    } \
} while (0)
