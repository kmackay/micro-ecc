cmake_minimum_required(VERSION 3.14)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/uECC.h" _uecc_ver_lines
     REGEX "^#define uECC_VERSION_(MAJOR|MINOR|PATCH) [0-9]+")
foreach(_line IN LISTS _uecc_ver_lines)
    if(_line MATCHES "^#define uECC_VERSION_(MAJOR|MINOR|PATCH) ([0-9]+)")
        set(_uecc_ver_${CMAKE_MATCH_1} "${CMAKE_MATCH_2}")
    endif()
endforeach()
project(micro-ecc
        VERSION "${_uecc_ver_MAJOR}.${_uecc_ver_MINOR}.${_uecc_ver_PATCH}"
        LANGUAGES C)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(UECC_IS_TOP_LEVEL ON)
else()
    set(UECC_IS_TOP_LEVEL OFF)
endif()

# Compile-time configuration options (defaults match uECC.h / optimization-levels.inc)
set(UECC_OPTIMIZATION_LEVEL "2" CACHE STRING "uECC_OPTIMIZATION_LEVEL (0-6)")
set_property(CACHE UECC_OPTIMIZATION_LEVEL PROPERTY STRINGS 0 1 2 3 4 5 6)
if(NOT UECC_OPTIMIZATION_LEVEL MATCHES "^[0-6]$")
    message(FATAL_ERROR "UECC_OPTIMIZATION_LEVEL must be an integer from 0 to 6 (got '${UECC_OPTIMIZATION_LEVEL}')")
endif()

option(UECC_CONSTANT_TIME             "Enable full constant-time primitives (uECC_CONSTANT_TIME)" OFF)
set(UECC_CACHE_SAFE          "AUTO" CACHE STRING "uECC_CACHE_SAFE: AUTO, ON, or OFF (AUTO = ON on x86-64/ARM64, OFF on embedded)")
set_property(CACHE UECC_CACHE_SAFE PROPERTY STRINGS AUTO ON OFF)
if(UECC_CONSTANT_TIME AND UECC_OPTIMIZATION_LEVEL STREQUAL "0")
    message(FATAL_ERROR "UECC_CONSTANT_TIME=ON requires UECC_OPTIMIZATION_LEVEL >= 1")
endif()
option(UECC_SUPPORT_COMPRESSED_POINT  "Enable point compression/decompression (uECC_SUPPORT_COMPRESSED_POINT)" ON)
option(UECC_SUPPORT_RECOVER_PUBKEY    "Enable ECDSA recoverable signing and public key recovery (uECC_SUPPORT_RECOVER_PUBKEY)" OFF)
option(UECC_SUPPORT_NORMALIZE_SIGNATURE "Enable ECDSA low-S signature normalization (uECC_SUPPORT_NORMALIZE_SIGNATURE)" OFF)
option(UECC_RFC6979_CONFORMANT        "Use RFC 6979-conformant deterministic signing (uECC_RFC6979_CONFORMANT)" ON)
option(UECC_ENABLE_VLI_API            "Expose internal VLI API in uECC_vli.h (uECC_ENABLE_VLI_API)" OFF)
set(UECC_SECP256K1_GLV      "AUTO" CACHE STRING "uECC_SECP256K1_GLV: AUTO, ON, or OFF (AUTO = ON at L6 single-curve secp256k1 or x86-64/ARM64)")
set_property(CACHE UECC_SECP256K1_GLV PROPERTY STRINGS AUTO ON OFF)
set(UECC_SECP256K1_GLV_ECDH "AUTO" CACHE STRING "uECC_SECP256K1_GLV_ECDH: AUTO, ON, or OFF (AUTO = ON at L6 single-curve secp256k1 or x86-64)")
set_property(CACHE UECC_SECP256K1_GLV_ECDH PROPERTY STRINGS AUTO ON OFF)

option(UECC_SUPPORTS_SECP160R1        "Enable secp160r1 curve" ON)
option(UECC_SUPPORTS_SECP192R1        "Enable secp192r1 curve" ON)
option(UECC_SUPPORTS_SECP224R1        "Enable secp224r1 curve" ON)
option(UECC_SUPPORTS_SECP256R1        "Enable secp256r1 curve" ON)
option(UECC_SUPPORTS_SECP256K1        "Enable secp256k1 curve" ON)
option(UECC_SUPPORTS_SECP384R1        "Enable secp384r1 curve" OFF)
option(UECC_SUPPORTS_BRAINPOOLP256R1  "Enable brainpoolP256r1 curve" OFF)
option(UECC_SUPPORTS_BRAINPOOLP384R1  "Enable brainpoolP384r1 curve" OFF)
option(UECC_SUPPORTS_X25519           "Enable X25519 (Curve25519 ECDH, RFC 7748)" OFF)
option(UECC_SUPPORTS_ED25519          "Enable Ed25519 (Curve25519 EdDSA signatures, RFC 8032)" OFF)
option(UECC_SUPPORT_ED25519_CONTEXT   "Enable RFC 8032 Ed25519ctx and Ed25519ph" OFF)
option(UECC_ED25519_BUILTIN_SHA512    "Use built-in constant-time SHA-512 for Ed25519" ON)
option(UECC_SUPPORTS_ECDSA            "Enable ECDSA signing and verification (uECC_SUPPORTS_ECDSA)" ON)
option(UECC_SUPPORTS_SHA256           "Enable built-in SHA-256 uECC_HashContext adapter and ECDSA helpers (uECC_SUPPORTS_SHA256)" OFF)
option(UECC_SUPPORTS_SHA512           "Enable built-in SHA-512 uECC_HashContext adapter and ECDSA helpers (uECC_SUPPORTS_SHA512)" OFF)

# Optional architecture/algorithm overrides (leave empty for uECC auto-detection)
set(UECC_PLATFORM        "" CACHE STRING "Override uECC_PLATFORM (empty = auto-detect)")
set(UECC_WORD_SIZE       "" CACHE STRING "Override uECC_WORD_SIZE: 1, 2, 4, or 8 (empty = auto-detect)")
set(UECC_SHA512_CTX_SIZE "" CACHE STRING "Override uECC_SHA512_CTX_SIZE when uECC_ED25519_BUILTIN_SHA512=0 (empty = default 216)")
set(UECC_EXTRA_DEFINES   "" CACHE STRING "Semicolon-separated extra uECC_* definitions (e.g. uECC_SAFEGCD=1;uECC_VERIFY_METHOD=3)")

if(UECC_IS_TOP_LEVEL AND NOT CMAKE_CROSSCOMPILING)
    set(_uecc_default_tests ON)
else()
    set(_uecc_default_tests OFF)
endif()
option(UECC_BUILD_TESTS "Build standalone C tests" ${_uecc_default_tests})
option(UECC_INSTALL     "Generate install targets" ${UECC_IS_TOP_LEVEL})

add_library(micro-ecc STATIC uECC.c)
add_library(micro-ecc::micro-ecc ALIAS micro-ecc)

target_compile_features(micro-ecc PUBLIC c_std_99)

include(GNUInstallDirs)
target_include_directories(micro-ecc PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

# Propagate header-visible options as PUBLIC so consumers including uECC.h / uECC_vli.h
# see the exact same configuration as uECC.c.
target_compile_definitions(micro-ecc PUBLIC
    uECC_OPTIMIZATION_LEVEL=${UECC_OPTIMIZATION_LEVEL}
    uECC_CONSTANT_TIME=$<BOOL:${UECC_CONSTANT_TIME}>
    uECC_SUPPORT_COMPRESSED_POINT=$<BOOL:${UECC_SUPPORT_COMPRESSED_POINT}>
    uECC_SUPPORT_RECOVER_PUBKEY=$<BOOL:${UECC_SUPPORT_RECOVER_PUBKEY}>
    uECC_SUPPORT_NORMALIZE_SIGNATURE=$<BOOL:${UECC_SUPPORT_NORMALIZE_SIGNATURE}>
    uECC_RFC6979_CONFORMANT=$<BOOL:${UECC_RFC6979_CONFORMANT}>
    uECC_ENABLE_VLI_API=$<BOOL:${UECC_ENABLE_VLI_API}>
    uECC_SUPPORTS_secp160r1=$<BOOL:${UECC_SUPPORTS_SECP160R1}>
    uECC_SUPPORTS_secp192r1=$<BOOL:${UECC_SUPPORTS_SECP192R1}>
    uECC_SUPPORTS_secp224r1=$<BOOL:${UECC_SUPPORTS_SECP224R1}>
    uECC_SUPPORTS_secp256r1=$<BOOL:${UECC_SUPPORTS_SECP256R1}>
    uECC_SUPPORTS_secp256k1=$<BOOL:${UECC_SUPPORTS_SECP256K1}>
    uECC_SUPPORTS_secp384r1=$<BOOL:${UECC_SUPPORTS_SECP384R1}>
    uECC_SUPPORTS_brainpoolP256r1=$<BOOL:${UECC_SUPPORTS_BRAINPOOLP256R1}>
    uECC_SUPPORTS_brainpoolP384r1=$<BOOL:${UECC_SUPPORTS_BRAINPOOLP384R1}>
    uECC_SUPPORTS_x25519=$<BOOL:${UECC_SUPPORTS_X25519}>
    uECC_SUPPORTS_ed25519=$<BOOL:${UECC_SUPPORTS_ED25519}>
    uECC_SUPPORT_ED25519_CONTEXT=$<BOOL:${UECC_SUPPORT_ED25519_CONTEXT}>
    uECC_ED25519_BUILTIN_SHA512=$<BOOL:${UECC_ED25519_BUILTIN_SHA512}>
    uECC_SUPPORTS_ECDSA=$<BOOL:${UECC_SUPPORTS_ECDSA}>
    uECC_SUPPORTS_SHA256=$<BOOL:${UECC_SUPPORTS_SHA256}>
    uECC_SUPPORTS_SHA512=$<BOOL:${UECC_SUPPORTS_SHA512}>
)

set(_uecc_tri_values "AUTO" "ON" "OFF" "1" "0" "TRUE" "FALSE" "YES" "NO")
string(TOUPPER "${UECC_CACHE_SAFE}" _uecc_cache_safe_upper)
if(NOT _uecc_cache_safe_upper IN_LIST _uecc_tri_values)
    message(FATAL_ERROR "UECC_CACHE_SAFE must be AUTO, ON/1, or OFF/0 (got '${UECC_CACHE_SAFE}')")
endif()
if(NOT _uecc_cache_safe_upper STREQUAL "AUTO")
    target_compile_definitions(micro-ecc PRIVATE uECC_CACHE_SAFE=$<BOOL:${UECC_CACHE_SAFE}>)
endif()
string(TOUPPER "${UECC_SECP256K1_GLV}" _uecc_glv_upper)
if(NOT _uecc_glv_upper IN_LIST _uecc_tri_values)
    message(FATAL_ERROR "UECC_SECP256K1_GLV must be AUTO, ON/1, or OFF/0 (got '${UECC_SECP256K1_GLV}')")
endif()
if(NOT _uecc_glv_upper STREQUAL "AUTO")
    target_compile_definitions(micro-ecc PRIVATE uECC_SECP256K1_GLV=$<BOOL:${UECC_SECP256K1_GLV}>)
endif()
string(TOUPPER "${UECC_SECP256K1_GLV_ECDH}" _uecc_glv_ecdh_upper)
if(NOT _uecc_glv_ecdh_upper IN_LIST _uecc_tri_values)
    message(FATAL_ERROR "UECC_SECP256K1_GLV_ECDH must be AUTO, ON/1, or OFF/0 (got '${UECC_SECP256K1_GLV_ECDH}')")
endif()
if(NOT _uecc_glv_ecdh_upper STREQUAL "AUTO")
    target_compile_definitions(micro-ecc PRIVATE uECC_SECP256K1_GLV_ECDH=$<BOOL:${UECC_SECP256K1_GLV_ECDH}>)
endif()
if(NOT UECC_PLATFORM STREQUAL "")
    target_compile_definitions(micro-ecc PUBLIC uECC_PLATFORM=${UECC_PLATFORM})
endif()
if(NOT UECC_WORD_SIZE STREQUAL "")
    target_compile_definitions(micro-ecc PUBLIC uECC_WORD_SIZE=${UECC_WORD_SIZE})
endif()
if(NOT UECC_SHA512_CTX_SIZE STREQUAL "")
    target_compile_definitions(micro-ecc PUBLIC uECC_SHA512_CTX_SIZE=${UECC_SHA512_CTX_SIZE})
endif()
if(UECC_EXTRA_DEFINES)
    target_compile_definitions(micro-ecc PRIVATE ${UECC_EXTRA_DEFINES})
endif()

if(WIN32)
    target_link_libraries(micro-ecc PUBLIC bcrypt)
endif()

if(UECC_BUILD_TESTS)
    include(CTest)
    set(_uecc_has_weierstrass OFF)
    if(UECC_SUPPORTS_SECP160R1 OR UECC_SUPPORTS_SECP192R1 OR UECC_SUPPORTS_SECP224R1 OR
       UECC_SUPPORTS_SECP256R1 OR UECC_SUPPORTS_SECP256K1 OR UECC_SUPPORTS_SECP384R1 OR
       UECC_SUPPORTS_BRAINPOOLP256R1 OR UECC_SUPPORTS_BRAINPOOLP384R1)
        set(_uecc_has_weierstrass ON)
    endif()
    set(_uecc_tests)
    if(_uecc_has_weierstrass)
        list(APPEND _uecc_tests
            public_key_test_vectors
            test_ecdh
            test_compute
            test_exact_buffers
            test_rng_requirement
            test_pubkey_validation
        )
        if(UECC_SUPPORTS_ECDSA)
            list(APPEND _uecc_tests
                ecdsa_test_vectors
                test_ecdsa
                test_rfc6979
            )
            if(UECC_SUPPORT_RECOVER_PUBKEY OR UECC_SUPPORT_NORMALIZE_SIGNATURE)
                list(APPEND _uecc_tests test_recovery)
            endif()
        endif()
        if(UECC_SUPPORT_COMPRESSED_POINT)
            list(APPEND _uecc_tests test_compress)
        endif()
        if(UECC_ENABLE_VLI_API)
            list(APPEND _uecc_tests test_point_add test_mmod_fast)
        endif()
    endif()
    if(UECC_ENABLE_VLI_API)
        list(APPEND _uecc_tests test_vli_api)
    endif()
    if(UECC_SUPPORTS_X25519)
        list(APPEND _uecc_tests test_x25519)
    endif()
    if(UECC_SUPPORTS_ED25519 AND UECC_ED25519_BUILTIN_SHA512)
        list(APPEND _uecc_tests test_ed25519)
    endif()
    if(UECC_SUPPORTS_SHA256 OR UECC_SUPPORTS_SHA512)
        list(APPEND _uecc_tests test_hash)
    endif()
    foreach(_t IN LISTS _uecc_tests)
        add_executable(uecc_${_t} "test/${_t}.c")
        target_link_libraries(uecc_${_t} PRIVATE micro-ecc)
        add_test(NAME ${_t} COMMAND uecc_${_t})
    endforeach()
    if(_uecc_has_weierstrass AND UECC_SUPPORTS_ECDSA)
        add_executable(uecc_test_sign_r_mod_n "test/test_sign_r_mod_n.c")
        target_compile_features(uecc_test_sign_r_mod_n PRIVATE c_std_99)
        target_include_directories(uecc_test_sign_r_mod_n PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_compile_definitions(uecc_test_sign_r_mod_n PRIVATE
            uECC_OPTIMIZATION_LEVEL=${UECC_OPTIMIZATION_LEVEL}
            uECC_CONSTANT_TIME=$<BOOL:${UECC_CONSTANT_TIME}>
            uECC_SUPPORT_RECOVER_PUBKEY=$<BOOL:${UECC_SUPPORT_RECOVER_PUBKEY}>
            uECC_RFC6979_CONFORMANT=$<BOOL:${UECC_RFC6979_CONFORMANT}>
        )
        if(NOT UECC_PLATFORM STREQUAL "")
            target_compile_definitions(uecc_test_sign_r_mod_n PRIVATE uECC_PLATFORM=${UECC_PLATFORM})
        endif()
        if(NOT UECC_WORD_SIZE STREQUAL "")
            target_compile_definitions(uecc_test_sign_r_mod_n PRIVATE uECC_WORD_SIZE=${UECC_WORD_SIZE})
        endif()
        if(WIN32)
            target_link_libraries(uecc_test_sign_r_mod_n PRIVATE bcrypt)
        endif()
        add_test(NAME test_sign_r_mod_n COMMAND uecc_test_sign_r_mod_n)
    endif()
endif()

if(UECC_INSTALL)
    install(TARGETS micro-ecc
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
    install(FILES uECC.h uECC_vli.h types.h
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
    )
endif()
