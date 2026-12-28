if(NOT SYSREPO_VERSION)
    message(FATAL_ERROR "Please use the root CMakeLists file instead.")
endif()

# correct RPATH usage on OS X
set(CMAKE_MACOSX_RPATH TRUE)

# list of all the examples
set(examples application_changes_example sr_set_item_example sr_get_items_example notif_subscribe_example
    notif_send_example rpc_send_example rpc_subscribe_example oper_data_pull_example oper_data_push_example
    oper_pull_push_example oper_data_poll_example)

foreach(app_name IN LISTS examples)
    add_executable(${app_name} ${app_name}.c)
    target_link_libraries(${app_name} sysrepo)
endforeach(app_name)

# example using a cipher, OpenSSL is not needed for anything else
find_package(OpenSSL)
if(OPENSSL_FOUND)
    add_executable(application_encrypt_example application_encrypt_example.c)
    target_link_libraries(application_encrypt_example sysrepo ${OPENSSL_CRYPTO_LIBRARY})
    target_include_directories(application_encrypt_example PRIVATE ${OPENSSL_INCLUDE_DIR})
else()
    message(STATUS "OpenSSL not found, example \"application_encrypt_example\" will not be built.")
endif()

# notifd client (in subdirectory, needs separate build)
add_executable(notifd_client notifd/notifd_client.c)
target_link_libraries(notifd_client sysrepo)

# oven plugin, a static build does not support plugins
if(BUILD_SHARED_LIBS)
    add_library(oven MODULE plugin/oven.c)
    set_target_properties(oven PROPERTIES PREFIX "")
    target_link_libraries(oven sysrepo)
endif()
