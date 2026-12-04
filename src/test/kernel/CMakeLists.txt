# The kernel fixture preserves the upstream signed transactions while allowing
# their coinbases to mature under XBTC regtest consensus.
find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
set(xbtc_fixture ${CMAKE_CURRENT_BINARY_DIR}/xbtc_regtest_blocks.h)
set(functional_framework ${PROJECT_SOURCE_DIR}/test/functional/test_framework)
add_custom_command(
  OUTPUT ${xbtc_fixture}
  COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/xbtc_regtest_blocks.py
          ${CMAKE_CURRENT_SOURCE_DIR}/block_data.h ${xbtc_fixture}
  DEPENDS xbtc_regtest_blocks.py block_data.h
          ${functional_framework}/blocktools.py ${functional_framework}/messages.py
          ${functional_framework}/xbtc_header.py ${functional_framework}/script.py
  VERBATIM
)

add_executable(test_kernel
    test_kernel.cpp
    ${xbtc_fixture}
)
target_include_directories(test_kernel PRIVATE ${CMAKE_CURRENT_BINARY_DIR})

target_link_libraries(test_kernel
  PRIVATE
    core_interface
    bitcoinkernel
    Boost::headers
)

add_windows_application_manifest(test_kernel)

add_test(NAME test_kernel COMMAND test_kernel)
