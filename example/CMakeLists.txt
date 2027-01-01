add_executable(acl_example main.cpp)

target_link_libraries(acl_example PRIVATE jyoushitou::Acl jyoushitou::Utils)

target_compile_options(acl_example PRIVATE
    "$<$<CXX_COMPILER_ID:MSVC>:/W4;/permissive-;/utf-8>"
    "$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra;-Wpedantic>"
)

# Windows 下把运行时 DLL 复制到 exe 旁边，避免直接运行 / CTest 时找不到
if(WIN32)
    set(_acl_runtime_dlls "")
    get_target_property(_acl_utils_type jyoushitou::Utils TYPE)
    if(_acl_utils_type STREQUAL "SHARED_LIBRARY")
        list(APPEND _acl_runtime_dlls "$<TARGET_FILE:jyoushitou::Utils>")
    endif()
    if(BUILD_SHARED_LIBS)
        list(APPEND _acl_runtime_dlls "$<TARGET_FILE:Acl>")
    endif()

    if(_acl_runtime_dlls)
        add_custom_command(TARGET acl_example POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                    ${_acl_runtime_dlls}
                    "$<TARGET_FILE_DIR:acl_example>"
            VERBATIM
        )
    endif()
endif()
