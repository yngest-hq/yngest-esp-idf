# Copyright 2026 The yngest Authors
# SPDX-License-Identifier: CC0-1.0
cmake_minimum_required(VERSION 3.16)
# main/idf_component.yml pulls yngest/yngest from the ESP Component Registry. That is what a
# project made with `idf.py create-project-from-example "yngest/yngest:wake_loop"` uses.
# Inside the SDK repository the example builds against the component two folders up instead,
# whatever that folder is called, so the component manager stays off here.
# That works only while every dependency of the component ships inside ESP-IDF (mqtt, json and
# the rest of its REQUIRES are built in up to 5.5 at least). If a later ESP-IDF moves one of them
# to the registry, turn the component manager back on here and add that dependency.
if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/../../include/yngest.h")
    set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../..")
    set(ENV{IDF_COMPONENT_MANAGER} 0)
endif()
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(yngest_wake_loop)
