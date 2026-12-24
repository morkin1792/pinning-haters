cmake_minimum_required(VERSION 3.22)
project(pinning_haters_host_tests C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(JNI ${CMAKE_CURRENT_SOURCE_DIR}/../module/jni)
find_program(JAVAC javac REQUIRED)  # the JDK's jni.h; find_package(JNI) also asks for AWT
file(REAL_PATH ${JAVAC} JAVAC)
cmake_path(GET JAVAC PARENT_PATH JDK_INCLUDE)
cmake_path(REPLACE_FILENAME JDK_INCLUDE include)

add_executable(test_dex_patcher dex_patcher/test_dex_patcher.cpp
    ${JNI}/dex/dex_parser.cpp ${JNI}/dex/dex_patcher.cpp ${JNI}/hooks/targets_java.cpp)
target_include_directories(test_dex_patcher PRIVATE ${JNI})
target_link_libraries(test_dex_patcher PRIVATE z)

add_executable(test_got host/test_got.cpp ${JNI}/got/got_hook.cpp)
target_include_directories(test_got PRIVATE ${JNI})
target_link_libraries(test_got PRIVATE pthread)

add_executable(test_config host/test_config.cpp ${JNI}/config/config.cpp)
target_include_directories(test_config PRIVATE ${JNI})

add_executable(test_boringssl_table host/test_boringssl_table.cpp ${JNI}/tls/boringssl_table.cpp ${JNI}/tls/chain_swap.cpp ${JNI}/tls/openssl_table.cpp ${JNI}/tls/http_engine.cpp ${JNI}/tls/jni_table.cpp ${JNI}/tls/conscrypt_chain.cpp ${JNI}/tls/rust_roots.cpp ${JNI}/tls/rust_verifier.cpp ${JNI}/tls/mbedtls_static.cpp ${JNI}/tls/bundled_tls.cpp ${JNI}/got/got_hook.cpp)
target_include_directories(test_boringssl_table PRIVATE ${JNI} ${JDK_INCLUDE} ${JDK_INCLUDE}/linux)
target_link_libraries(test_boringssl_table PRIVATE pthread)

add_executable(test_self_remap host/test_self_remap.cpp ${JNI}/hide/self_remap.cpp)
target_include_directories(test_self_remap PRIVATE ${JNI})

add_executable(test_unity_il2cpp host/test_unity_il2cpp.cpp ${JNI}/tls/unity_il2cpp.cpp ${JNI}/got/got_hook.cpp)
target_include_directories(test_unity_il2cpp PRIVATE ${JNI})
target_link_libraries(test_unity_il2cpp PRIVATE pthread)

# Stand-ins under the names the hook looks for, loaded at run time.
add_library(mono_runtime MODULE mono_btls/runtime.c)
set_target_properties(mono_runtime PROPERTIES OUTPUT_NAME monosgen-2.0)
add_library(mono_btls_shared MODULE mono_btls/btls.c)
set_target_properties(mono_btls_shared PROPERTIES OUTPUT_NAME mono-btls-shared)
add_executable(test_mono_btls host/test_mono_btls.cpp ${JNI}/tls/mono_btls.cpp ${JNI}/got/got_hook.cpp)
target_include_directories(test_mono_btls PRIVATE ${JNI})
target_link_libraries(test_mono_btls PRIVATE pthread)
add_dependencies(test_mono_btls mono_runtime mono_btls_shared)

add_executable(test_relay host/test_relay.cpp ${JNI}/companion_relay.cpp ${JNI}/companion_net.cpp)
target_include_directories(test_relay PRIVATE ${JNI})
target_link_libraries(test_relay PRIVATE pthread)

add_library(ssl MODULE companion_chain/ssl.c)
target_link_options(ssl PRIVATE -Wl,-soname,libssl.so)
add_library(crypto MODULE companion_chain/ssl.c)
target_link_options(crypto PRIVATE -Wl,-soname,libcrypto.so)
add_executable(test_companion_chain host/test_companion_chain.cpp ${JNI}/companion_net.cpp)
target_include_directories(test_companion_chain PRIVATE ${JNI})
target_link_libraries(test_companion_chain PRIVATE pthread)
add_dependencies(test_companion_chain ssl crypto)

foreach(t test_dex_patcher test_got test_config test_boringssl_table test_self_remap test_unity_il2cpp test_mono_btls test_relay test_companion_chain)
    target_compile_options(${t} PRIVATE -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    target_link_options(${t} PRIVATE -fsanitize=address,undefined)
endforeach()
