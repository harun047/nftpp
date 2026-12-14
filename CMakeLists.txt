cmake_minimum_required(VERSION 3.16)
project(nftpp VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)


#-----------------------
option(NFTPP_ENABLE_SANITIZERS "Build with AddressSanitizer + UBSan" OFF)
option(NFTPP_BUILD_EXAMPLES "Build programs in examples/" OFF)
option(NFTPP_BUILD_TESTS "Build the tests in tests/ (needs GoogleTest, or downloads it)" OFF)


#Dependencies
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBNFTNL REQUIRED IMPORTED_TARGET libnftnl)
pkg_check_modules(LIBMNL REQUIRED IMPORTED_TARGET libmnl)


#---Library---
add_library(nftpp
    src/expr_builders.hpp
    src/rule.cpp
    src/batch.cpp
    src/expr.cpp
    src/attr_walk.hpp
    src/attr_walk.cpp
    src/nat_target.cpp
    src/addr.hpp
    src/helpers.hpp
    src/addr.cpp
    src/kernel_values.cpp
    )

add_library(nftpp::nftpp ALIAS nftpp)


target_include_directories(nftpp
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>

    PRIVATE 
        ${CMAKE_CURRENT_SOURCE_DIR}/src #expr_builders.hpp 
)

target_link_libraries(nftpp
    PUBLIC
        PkgConfig::LIBMNL
        PkgConfig::LIBNFTNL
)



target_compile_options(nftpp PRIVATE -Wall -Wextra)




#---Documentation: cmake --build build --target docs  ->  build/docs/html/index.html---
find_package(Doxygen QUIET)
if(DOXYGEN_FOUND)
    add_custom_target(docs
        COMMAND ${DOXYGEN_EXECUTABLE} Doxyfile
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        COMMENT "Generating HTML documentation in build/docs/html"
        VERBATIM)
endif()

if(NFTPP_BUILD_EXAMPLES)
    set(NFTPP_EXAMPLES
        basic_firewall
        broken_batch
        port_only
        nat_gateway
        ssh_rate_limit
        ipv6_firewall
        packet_marks
        remove_rule
        error_handling
        print_rules)

    foreach(example IN LISTS NFTPP_EXAMPLES)
        add_executable(${example} examples/${example}.cpp)
        target_link_libraries(${example} PRIVATE nftpp)
    endforeach()
endif()

if(NFTPP_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()


#standard gnu directories 
include(GNUInstallDirs)

#install the headers (with nftpp prefix)
install(DIRECTORY include/nftpp
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

# install the libraries
install (TARGETS nftpp
         EXPORT nftppTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} # .a (static)
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} # .so (shared lib)
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} # .dll (Windows)
        INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install (EXPORT nftppTargets
        NAMESPACE nftpp::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nftpp
)

target_compile_features(nftpp PUBLIC cxx_std_20)

set_target_properties(nftpp PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
)

include(CMakePackageConfigHelpers)

configure_package_config_file(
    cmake/nftppConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/nftppConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nftpp)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/nftppConfigVersion.cmake
    COMPATIBILITY SameMinorVersion)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/nftppConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/nftppConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nftpp)


