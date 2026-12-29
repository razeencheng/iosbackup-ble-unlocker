cmake_minimum_required(VERSION 3.16)

if(DEFINED IOSBK_FW_VERSION)
    set(PROJECT_VER "${IOSBK_FW_VERSION}")
else()
    set(PROJECT_VER "1.0.0")
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(iosbackup_ble_unlocker)
