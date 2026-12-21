cmake_minimum_required(VERSION 3.16)
project(OnpSdkIOS LANGUAGES C CXX OBJCXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(
    ../include
    ../src
)

set(ONP_SOURCES
    OnpBridge.mm
    ../src/onp_core.cpp
    ../src/sha256.c
    ../src/monocypher.c
    ../src/monocypher-ed25519.c
)

# Build iOS Static Library (.a)
add_library(onp_ios_static STATIC ${ONP_SOURCES})
set_target_properties(onp_ios_static PROPERTIES OUTPUT_NAME "onp")

# Build iOS Dynamic Library (.dylib)
add_library(onp_ios_dylib SHARED ${ONP_SOURCES})
set_target_properties(onp_ios_dylib PROPERTIES OUTPUT_NAME "onp")

find_library(FOUNDATION_FRAMEWORK Foundation)
find_library(SECURITY_FRAMEWORK Security)

target_link_libraries(onp_ios_dylib PRIVATE ${FOUNDATION_FRAMEWORK} ${SECURITY_FRAMEWORK})
target_link_libraries(onp_ios_static PRIVATE ${FOUNDATION_FRAMEWORK} ${SECURITY_FRAMEWORK})
