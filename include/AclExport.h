/// @file        AclExport.h
/// @brief       导出宏：静态库展开为空，动态库按平台提供导入导出修饰
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027

#pragma once

// 该头文件随源码和安装包一起提供，不依赖 CMake 生成，编辑器可直接解析。
// CMake 约定：
//   - 静态库： PUBLIC 定义 ACL_STATIC_DEFINE
//   - 动态库构建本库： PRIVATE 定义 ACL_BUILDING_LIBRARY
//   - 动态库使用方： 不定义上述宏，Windows 下按 dllimport 处理
#ifndef ACL_API
#if defined(ACL_STATIC_DEFINE)
#  define ACL_API
#elif defined(_WIN32) || defined(__CYGWIN__)
#  if defined(ACL_BUILDING_LIBRARY)
#    define ACL_API __declspec(dllexport)
#  else
#    define ACL_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define ACL_API __attribute__((visibility("default")))
#else
#  define ACL_API
#endif
#endif
