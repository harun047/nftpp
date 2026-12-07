# Tests: cmake -S . -B build -DNFTPP_BUILD_TESTS=ON && cmake --build build && ctest --test-dir build

# GoogleTest: the system's if installed, otherwise downloaded
find_package(GTest QUIET)
if(NOT GTest_FOUND)
    include(FetchContent)
    FetchContent_Declare(googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.17.0.tar.gz)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
endif()
include(GoogleTest)

function(nftpp_test name)
    add_executable(${name} ${name}.cpp support.hpp rule_cases.hpp)
    target_link_libraries(${name} PRIVATE nftpp GTest::gtest ${ARGN})
    target_compile_options(${name} PRIVATE -Wall -Wextra)
    # one CTest test per GoogleTest test; GTEST_SKIP shows as "skipped"
    gtest_discover_tests(${name} DISCOVERY_TIMEOUT 30)
endfunction()

nftpp_test(rule_expr_test GTest::gtest_main) # every Rule method against nft
nftpp_test(input_test GTest::gtest_main)     # bad input throws
nftpp_test(kernel_test)                      # Batch against the kernel, in a private namespace (own main)

# Things that must not compile. Each file is built on its own; the test passes when the
# build fails. control_compiles.cpp holds the correct versions and must build, so a failure
# can't come from a broken setup.
file(GLOB compile_fail_sources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/compile_fail/*.cpp)
foreach(source ${compile_fail_sources})
    get_filename_component(case ${source} NAME_WE)
    add_library(compile_fail_${case} OBJECT EXCLUDE_FROM_ALL ${source})
    target_link_libraries(compile_fail_${case} PRIVATE nftpp)
    add_test(NAME compile_fail.${case}
             COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target compile_fail_${case})
    if(NOT case STREQUAL "control_compiles")
        set_tests_properties(compile_fail.${case} PROPERTIES WILL_FAIL TRUE)
    endif()
endforeach()
