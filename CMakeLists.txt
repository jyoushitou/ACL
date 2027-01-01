cmake_minimum_required(VERSION 3.20)

# ============================================================
# 顶层构建时自动查找 vcpkg toolchain（必须在 project() 之前设置）
#   优先级：-DCMAKE_TOOLCHAIN_FILE=... > VCPKG_ROOT > 常见安装路径
#   本组件复用 vcpkg 经典模式已安装的 jyoushitou-utils，而不是清单模式。
# ============================================================
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
        set(_acl_vcpkg_toolchain "")
        if(DEFINED ENV{VCPKG_ROOT})
            file(TO_CMAKE_PATH "$ENV{VCPKG_ROOT}" _acl_vcpkg_root)
            if(EXISTS "${_acl_vcpkg_root}/scripts/buildsystems/vcpkg.cmake")
                set(_acl_vcpkg_toolchain "${_acl_vcpkg_root}/scripts/buildsystems/vcpkg.cmake")
            endif()
        endif()
        if(NOT _acl_vcpkg_toolchain)
            foreach(_acl_vcpkg_candidate IN ITEMS
                "C:/vcpkg"
                "D:/vcpkg"
                "D:/app/vcpkg"
                "E:/app/vcpkg"
                "$ENV{USERPROFILE}/vcpkg")
                if(EXISTS "${_acl_vcpkg_candidate}/scripts/buildsystems/vcpkg.cmake")
                    set(_acl_vcpkg_toolchain "${_acl_vcpkg_candidate}/scripts/buildsystems/vcpkg.cmake")
                    break()
                endif()
            endforeach()
        endif()
        if(_acl_vcpkg_toolchain)
            set(CMAKE_TOOLCHAIN_FILE "${_acl_vcpkg_toolchain}" CACHE FILEPATH "vcpkg toolchain file")
            message(STATUS "找到 vcpkg toolchain: ${_acl_vcpkg_toolchain}")
        else()
            message(STATUS "未自动找到 vcpkg toolchain，将尝试从当前 CMake 搜索路径查找 jyoushitou-utils")
        endif()
    endif()

    # 与同目录其它组件一致：复用全局已安装目录，避免已有 vcpkg.json 时切到 vcpkg_installed
    set(VCPKG_MANIFEST_MODE OFF CACHE BOOL "关闭 vcpkg 清单模式，复用全局已安装目录")
endif()

project(Acl
    VERSION 1.0.0
    DESCRIPTION "Generic action-based access control (ACL) component for C++17"
    LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(ACL_PACKAGE_NAME "jyoushitou-acl")
set(ACL_IS_TOP_LEVEL OFF)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(ACL_IS_TOP_LEVEL ON)
endif()

option(ACL_BUILD_EXAMPLE "构建 ACL 示例程序 acl_example" ${ACL_IS_TOP_LEVEL})
option(ACL_BUILD_TESTS "把 Python 测试注册到 CTest（需要 ACL_BUILD_EXAMPLE）" ${ACL_IS_TOP_LEVEL})

if(NOT DEFINED BUILD_SHARED_LIBS)
    set(BUILD_SHARED_LIBS OFF)
endif()
if(BUILD_SHARED_LIBS)
    set(ACL_LIBRARY_TYPE SHARED)
else()
    set(ACL_LIBRARY_TYPE STATIC)
endif()

# ============================================================
# 依赖：vcpkg 的 jyoushitou-utils 工具包，导入目标 jyoushitou::Utils
# ============================================================
find_package(jyoushitou-utils CONFIG REQUIRED)
message(STATUS "Utils 组件: jyoushitou-utils（目标 jyoushitou::Utils）")

# ============================================================
# ACL 库组件
# ============================================================
add_library(Acl
    ${ACL_LIBRARY_TYPE}
    source/Acl.cpp
    source/AclFile.cpp
    source/AclTypes.cpp
    source/AclDetail.h
    include/Acl.h
    include/AclTypes.h
    include/AclExport.h
)
add_library(jyoushitou::Acl ALIAS Acl)

if(BUILD_SHARED_LIBS)
    # 动态库构建时由源码中的 AclExport.h 据此生成 __declspec(dllexport)
    target_compile_definitions(Acl PRIVATE ACL_BUILDING_LIBRARY)
else()
    # 静态库使用方也需要看到该宏，否则会把 ACL_API 当成 dllimport
    target_compile_definitions(Acl PUBLIC ACL_STATIC_DEFINE)
endif()

target_include_directories(Acl
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_compile_features(Acl PUBLIC cxx_std_17)

target_compile_options(Acl PRIVATE
    "$<$<CXX_COMPILER_ID:MSVC>:/W4;/permissive-;/utf-8>"
    "$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra;-Wpedantic>"
)

# Acl.h 的注释是 UTF-8 中文：MSVC 使用方也必须按 UTF-8 解析，
# 否则安装后的头文件在 GBK 代码页下会被误解析。通过导入目标自动传递 /utf-8。
target_compile_options(Acl INTERFACE
    "$<$<CXX_COMPILER_ID:MSVC>:/utf-8>"
)

target_link_libraries(Acl PRIVATE jyoushitou::Utils)

set_target_properties(Acl PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    DEBUG_POSTFIX ""
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

# ============================================================
# 安装：库本体、公开头文件、CMake 包配置
# ============================================================
install(TARGETS Acl
    EXPORT AclTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp"
)

install(EXPORT AclTargets
    FILE ${ACL_PACKAGE_NAME}-targets.cmake
    NAMESPACE jyoushitou::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${ACL_PACKAGE_NAME}
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/${ACL_PACKAGE_NAME}-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/${ACL_PACKAGE_NAME}-config.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${ACL_PACKAGE_NAME}
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/${ACL_PACKAGE_NAME}-config-version.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/${ACL_PACKAGE_NAME}-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/${ACL_PACKAGE_NAME}-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${ACL_PACKAGE_NAME}
)

install(FILES
    ${CMAKE_CURRENT_SOURCE_DIR}/README.md
    ${CMAKE_CURRENT_SOURCE_DIR}/LICENSE
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/doc/Acl
)

# ============================================================
# 示例与测试
# ============================================================
if(ACL_BUILD_TESTS AND NOT ACL_BUILD_EXAMPLE)
    message(FATAL_ERROR "ACL_BUILD_TESTS=ON 需要同时开启 ACL_BUILD_EXAMPLE：Python 测试直接运行 acl_example")
endif()

if(ACL_BUILD_EXAMPLE)
    add_subdirectory(example)
endif()

if(ACL_BUILD_TESTS)
    enable_testing()
    find_package(Python3 3.8 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME acl_python_test
            COMMAND Python3::Interpreter
                    ${CMAKE_CURRENT_SOURCE_DIR}/test/test_acl.py
                    --exe $<TARGET_FILE:acl_example>
        )
    else()
        message(WARNING "ACL_BUILD_TESTS=ON，但未找到 Python 3.8+，Python 测试未注册")
    endif()
endif()

message(STATUS "Acl ${PROJECT_VERSION}: ${ACL_LIBRARY_TYPE} 库，导出目标 jyoushitou::Acl")
