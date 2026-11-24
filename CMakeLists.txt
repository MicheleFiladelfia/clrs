cmake_minimum_required(VERSION 3.22)
project(clrs VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(CLRS_BUILD_TESTS "Build CLRS unit tests" ON)

if(NOT TARGET OpenSSL::Crypto)
    if(APPLE AND NOT DEFINED OPENSSL_ROOT_DIR)
        if(EXISTS "/opt/homebrew/opt/openssl@3")
            set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3")
        elseif(EXISTS "/usr/local/opt/openssl@3")
            set(OPENSSL_ROOT_DIR "/usr/local/opt/openssl@3")
        endif()
    endif()
    find_package(OpenSSL 3.0 REQUIRED)
endif()

if(NOT TARGET secp256k1)
    include(FetchContent)
    set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "" FORCE)
    set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "" FORCE)
    set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
    set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(SECP256K1_INSTALL OFF CACHE BOOL "" FORCE)
    set(SECP256K1_DISABLE_SHARED ON CACHE BOOL "" FORCE)
    set(SECP256K1_ENABLE_MODULE_ECDH OFF CACHE BOOL "" FORCE)
    set(SECP256K1_ENABLE_MODULE_RECOVERY OFF CACHE BOOL "" FORCE)
    set(SECP256K1_ENABLE_MODULE_EXTRAKEYS OFF CACHE BOOL "" FORCE)
    set(SECP256K1_ENABLE_MODULE_SCHNORRSIG OFF CACHE BOOL "" FORCE)
    set(SECP256K1_ENABLE_MODULE_MUSIG OFF CACHE BOOL "" FORCE)
    set(SECP256K1_ENABLE_MODULE_ELLSWIFT OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        secp256k1
        GIT_REPOSITORY https://github.com/bitcoin-core/secp256k1.git
        GIT_TAG        v0.7.1
        GIT_SHALLOW    TRUE
    )
    FetchContent_MakeAvailable(secp256k1)
endif()

add_library(clrs STATIC
    src/types.cpp
    src/ring.cpp
    src/clrs.cpp
    src/crypto/random.cpp
    src/crypto/sha256.cpp
    src/crypto/secp256k1.cpp
)
add_library(clrs::clrs ALIAS clrs)
target_compile_features(clrs PUBLIC cxx_std_20)
target_include_directories(clrs
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_link_libraries(clrs
    PRIVATE
        OpenSSL::Crypto
        secp256k1
)

if(CLRS_BUILD_TESTS)
    include(CTest)
    enable_testing()

    if(NOT TARGET GTest::gtest_main)
        include(FetchContent)
        set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
        set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            googletest
            GIT_REPOSITORY https://github.com/google/googletest.git
            GIT_TAG        v1.17.0
            GIT_SHALLOW    TRUE
        )
        FetchContent_MakeAvailable(googletest)
    endif()

    include(GoogleTest)
    add_executable(clrs_crypto_test
        tests/crypto/random_test.cpp
        tests/crypto/sha256_test.cpp
        tests/crypto/secp256k1_test.cpp
    )
    target_include_directories(clrs_crypto_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(clrs_crypto_test PRIVATE clrs::clrs GTest::gtest_main)
    gtest_discover_tests(clrs_crypto_test)

    add_executable(clrs_test
        tests/clrs_test.cpp
    )
    target_link_libraries(clrs_test PRIVATE clrs::clrs GTest::gtest_main)
    gtest_discover_tests(clrs_test)
endif()
