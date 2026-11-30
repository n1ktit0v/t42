cmake_minimum_required(VERSION 3.5)

##
## mkdir build && cd build
##
## cmake -DBerkeleyDB_ROOT:STRING=/opt/homebrew/Cellar/berkeley-db@4/4.8.30 ..
## cmake ..
##

project(42d VERSION 0.12.0 LANGUAGES C CXX)

# Enforce sizeof(size_t) == 8 by default
if (NOT ALLOW_32BIT AND NOT CMAKE_SIZEOF_VOID_P MATCHES "8")
    message(FATAL_ERROR "Only 64-bit processors (x86_64, AArch64) are supported")
endif ()

# Force generic scrypt on 32 bit platforms
if (NOT CMAKE_SIZEOF_VOID_P MATCHES "8")
    set(USE_GENERIC_SCRYPT True)
endif()

find_program(CCACHE_FOUND ccache)
if(CCACHE_FOUND)
    set(CMAKE_C_COMPILER_LAUNCHER ccache)
    set(CMAKE_CXX_COMPILER_LAUNCHER ccache)
endif(CCACHE_FOUND)

if (NOT MSVC)
if (NOT WIN32)
set(FPIC "-fPIC")
endif()
set (CMAKE_C_FLAGS "-flto=auto -O3 ${FPIC} -Wno-deprecated -Wno-deprecated-declarations -fstack-protector-all")
set (CMAKE_CXX_FLAGS "${CMAKE_C_FLAGS} -Wno-unused-parameter -fexceptions -frtti")
else()
set(CMAKE_C_FLAGS "/O2")
set(CMAKE_CXX_FLAGS "/O2 /GR /EHsc")
endif()

set(CMAKE_CXX_EXTENSIONS OFF)

set(Boost_USE_STATIC_LIBS   ON)
if(WIN32)
set(Boost_USE_STATIC_RUNTIME ON)
endif()
find_package(Boost REQUIRED COMPONENTS atomic chrono filesystem program_options thread)

set(OPENSSL_USE_STATIC_LIBS ON)
find_package(OpenSSL)
if (NOT OpenSSL_FOUND)
set(OPENSSL_USE_STATIC_LIBS OFF)
find_package(OpenSSL REQUIRED)
endif()

add_subdirectory(additional/IXWebSocket)

# Set default root path for berkeley db
if (NOT BerkeleyDB_ROOT)
set(BerkeleyDB_ROOT /usr)
endif()

# Set default include path for berkeley db
if (NOT BerkeleyDB_INC)
set(BerkeleyDB_INC ${BerkeleyDB_ROOT}/include)
endif()

if (NOT EXISTS ${BerkeleyDB_INC}/db_cxx.h)
    message(FATAL_ERROR "Unable to find db_cxx.h header file in ${BerkeleyDB_INC} directory. Try to specify either include directory path via BerkeleyDB_INC or berkeley db root path via BerkeleyDB_ROOT variable.")
endif()

# Set default library path for berkeley db
if (NOT BerkeleyDB_LIBS)
set(BerkeleyDB_LIBS ${BerkeleyDB_ROOT}/lib)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
# Workaround for linux distributions
    execute_process (
        COMMAND bash -c "test -d ${BerkeleyDB_LIBS}/${CMAKE_SYSTEM_PROCESSOR}-linux-gnu && echo -n 'present' || echo -n 'absent'"
        OUTPUT_VARIABLE dirPresent
    )
    if(dirPresent STREQUAL "present")
        set(BerkeleyDB_LIBS ${BerkeleyDB_LIBS}/${CMAKE_SYSTEM_PROCESSOR}-linux-gnu)
    endif()
endif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
endif()

# Set default library name for berkeley db
if (NOT BerkeleyDB_LIB_name)
set(BerkeleyDB_LIB_name libdb_cxx)
endif()

set(generic_sources 
    ${CMAKE_CURRENT_SOURCE_DIR}/addrman.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/alert.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/allocators.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/base58.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/bignum.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/bitcoinrpc.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/checkpoints.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/coincontrol.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/crypter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/db.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/init.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/ipcollector.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/irc.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/kernel.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/kernel_worker.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/kernelrecord.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/falconkey.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/falconverify.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/key.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/keystore.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/main.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/miner.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/net.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/netbase.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/noui.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/ntp.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/protocol.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/random.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/rpcblockchain.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/rpcdump.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/rpcmining.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/rpcnet.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/rpcrawtransaction.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/rpcwallet.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/script.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/streams.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/stun.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/sync.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/timedata.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/uint256.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/util.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/version.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/wallet.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/walletdb.cpp
)

list(APPEND ALL_SOURCES ${generic_sources})
list(APPEND ALL_LIBRARIES ${Boost_LIBRARIES} ixwebsocket OpenSSL::Crypto)

if (WIN32)
    # Windows-specific libraries
    list(APPEND ALL_LIBRARIES kernel32 user32 gdi32 comdlg32 winspool winmm shell32 comctl32 ole32 oleaut32 uuid rpcrt4 advapi32 ws2_32 mswsock shlwapi pthread)
    list(APPEND ALL_DEFINITIONS WIN32)

    # Resources
    configure_file(${CMAKE_CURRENT_SOURCE_DIR}/bitcoin.rc bitcoin.rc)
    list(APPEND ALL_SOURCES ${CMAKE_BINARY_DIR}/bitcoin.rc)
endif()

# Some systems need rt library
if (NOT WIN32 AND NOT APPLE)
    list(APPEND ALL_LIBRARIES rt)
endif()

# Try various libdb library file extensions
foreach(ext a so dylib lib)
if (EXISTS ${BerkeleyDB_LIBS}/${BerkeleyDB_LIB_name}.${ext})
    list(APPEND ALL_LIBRARIES ${BerkeleyDB_LIBS}/${BerkeleyDB_LIB_name}.${ext})
    set (BDB_FOUND True)
    break()
endif()
endforeach()

if (NOT BDB_FOUND)
    message(FATAL_ERROR "Unable to find ${BerkeleyDB_LIB_name} library in ${BerkeleyDB_LIBS} directory. Try to specify either library path via BerkeleyDB_LIBS or berkeley db root path via BerkeleyDB_ROOT variable. You can also use BerkeleyDB_LIB_name variable to provide alternative file name search for.")
endif()

# VPN marketplace support (libssh transport); optional at configure time
if (DEFINED WITH_VPN)
set(WITH_VPN_EXPLICIT ON)
else()
set(WITH_VPN ON)
set(WITH_VPN_EXPLICIT OFF)
endif()

set(LIBSSH_FOUND OFF)
set(LIBSSH_INCLUDE_DIRS "")
if (WITH_VPN)
    # Set default root path for libssh
    if (NOT Libssh_ROOT)
    set(Libssh_ROOT /usr)
    endif()

    # Auto-detect staged trees built by dependencies/libssh/build.sh
    if (NOT EXISTS ${Libssh_ROOT}/include/libssh/libssh.h)
    get_filename_component(LIBSSH_DEPS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../dependencies/libssh ABSOLUTE)
    if (WIN32)
    file(GLOB LIBSSH_STAGED ${LIBSSH_DEPS_DIR}/*-w64-mingw32)
    else()
    file(GLOB LIBSSH_STAGED ${LIBSSH_DEPS_DIR}/*-linux-gnu)
    endif()
    if (LIBSSH_STAGED)
    list(GET LIBSSH_STAGED 0 Libssh_ROOT)
    message(STATUS "libssh: using staged ${Libssh_ROOT}")
    endif()
    endif()

    # Set default include path for libssh
    if (NOT Libssh_INC)
    set(Libssh_INC ${Libssh_ROOT}/include)
    endif()

    if (EXISTS ${Libssh_INC}/libssh/libssh.h)
        set(LIBSSH_INCLUDE_DIRS ${Libssh_INC})
        # Set default library path for libssh
        if (NOT Libssh_LIBS)
        set(Libssh_LIBS ${Libssh_ROOT}/lib)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # Workaround for linux distributions
            execute_process (
                COMMAND bash -c "test -d ${Libssh_LIBS}/${CMAKE_SYSTEM_PROCESSOR}-linux-gnu && echo -n 'present' || echo -n 'absent'"
                OUTPUT_VARIABLE dirPresent
            )
            if(dirPresent STREQUAL "present")
                set(Libssh_LIBS ${Libssh_LIBS}/${CMAKE_SYSTEM_PROCESSOR}-linux-gnu)
            endif()
        endif()
        endif()

        # Set default library name for libssh
        if (NOT Libssh_LIB_name)
        set(Libssh_LIB_name libssh)
        endif()

        foreach(ext a so dylib lib)
        if (EXISTS ${Libssh_LIBS}/${Libssh_LIB_name}.${ext})
            list(APPEND ALL_LIBRARIES ${Libssh_LIBS}/${Libssh_LIB_name}.${ext})
            set (LIBSSH_FOUND ON)
            break()
        endif()
        endforeach()
    endif()

    if (NOT LIBSSH_FOUND)
    if (WITH_VPN_EXPLICIT)
        message(FATAL_ERROR "WITH_VPN=ON but libssh was not found. Install libssh-dev, build the staged dependency (dependencies/libssh/setup.sh && dependencies/libssh/build.sh x86_64 linux-gnu), or pass -DLibssh_ROOT/-DLibssh_INC. Use -DWITH_VPN=OFF to build without the VPN marketplace.")
    else()
        message(WARNING "libssh not found: building WITHOUT VPN marketplace support (vpn*.cpp excluded). Install libssh-dev or run dependencies/libssh/{setup.sh,build.sh} and re-run cmake to enable it, or pass -DWITH_VPN=ON to make libssh required.")
        set(WITH_VPN OFF)
    endif()
    endif()
endif()

if (WITH_VPN)
    list(APPEND ALL_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/vpnproto.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/vpnnode.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/vpnclient.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/vpnssh.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/vpnwallet.cpp
    )
    list(APPEND ALL_DEFINITIONS WITH_VPN)
else()
    message(STATUS "VPN marketplace support disabled (WITH_VPN=OFF)")
endif()

# Disable useless targets
option(LEVELDB_BUILD_TESTS "Build LevelDB's unit tests" OFF)
option(LEVELDB_BUILD_BENCHMARKS "Build LevelDB's benchmarks" OFF)
option(LEVELDB_INSTALL "Install LevelDB's header and library" OFF)

add_subdirectory(additional/leveldb)
list(APPEND ALL_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/txdb-leveldb.cpp)
list(APPEND ALL_LIBRARIES leveldb)

if (NOT USE_GENERIC_SCRYPT)
    list( APPEND ALL_SOURCES ${generic_sources} ${CMAKE_CURRENT_SOURCE_DIR}/crypto/scrypt/intrin/scrypt-intrin.cpp )
    list(APPEND ALL_DEFINITIONS USE_INTRIN)
else()
    list( APPEND ALL_SOURCES ${generic_sources} ${CMAKE_CURRENT_SOURCE_DIR}/crypto/scrypt/generic/scrypt-generic.cpp )
endif()

# Generate build info header
execute_process (
    COMMAND sh -c "${CMAKE_CURRENT_SOURCE_DIR}/../share/genbuild.sh ${CMAKE_CURRENT_SOURCE_DIR}/build.h"
    OUTPUT_VARIABLE outVar
)
list(APPEND ALL_DEFINITIONS HAVE_BUILD_INFO USE_IPV6 BOOST_SPIRIT_THREADSAFE)

add_executable(42d ${ALL_SOURCES})

set(liboqs_DIR "/usr/local/lib/cmake/liboqs")
# Consensus-tested with liboqs 0.16.0; other versions must pass the startup self-test
find_package(liboqs REQUIRED)

target_precompile_headers(42d
  PRIVATE
    <algorithm>
    <cassert>
    <cerrno>
    <cinttypes>
    <climits>
    <condition_variable>
    <csignal>
    <cstdarg>
    <cstdint>
    <cstdio>
    <cstring>
    <ctime>
    <deque>
    <fstream>
    <functional>
    <iomanip>
    <ios>
    <iostream>
    <limits>
    <list>
    <map>
    <memory>
    <mutex>
    <ostream>
    <regex>
    <set>
    <stdexcept>
    <sstream>
    <string>
    <tuple>
    <type_traits>
    <variant>
    <vector>
    <utility>
)

if (NOT MSVC)
list(APPEND ALL_DEFINITIONS _FORTIFY_SOURCE=2)
set(ALL_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fstack-protector-all")
if (WIN32)
list(APPEND ALL_LIBRARIES mingw32 ssp)
set(ALL_LINKER_FLAGS "${ALL_LINKER_FLAGS} -static-libgcc -static")
endif()
set(CMAKE_EXE_LINKER_FLAGS ${ALL_LINKER_FLAGS} CACHE INTERNAL "")
endif()

target_include_directories(42d PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/json ${BerkeleyDB_INC} ${LIBSSH_INCLUDE_DIRS} ${CMAKE_CURRENT_SOURCE_DIR}/additional/leveldb/helpers ${Boost_INCLUDE_DIRS})

target_link_libraries(42d ${ALL_LIBRARIES} OQS::oqs)

target_compile_features(42d PUBLIC cxx_std_17)
set_property(TARGET 42d PROPERTY CXX_STANDARD 17)
set_property(TARGET 42d PROPERTY CXX_STANDARD_REQUIRED TRUE)
set_property(TARGET 42d PROPERTY COMPILE_DEFINITIONS ${ALL_DEFINITIONS})
set_property(TARGET 42d PROPERTY CMAKE_WARN_DEPRECATED FALSE)
