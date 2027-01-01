/// @file        AclDetail.h
/// @brief       ACL 内部校验辅助（不安装、不对外导出）
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027

#pragma once

#include <stdexcept>
#include <string>
#include <vector>

#include "AclTypes.h"

namespace acl::detail
{
    /// @brief 检查匹配方式是否为已定义的值
    inline bool IsValidMatchMode(MatchMode mode) noexcept
    {
        return mode == MatchMode::AnyOf || mode == MatchMode::AllOf;
    }

    /// @brief 校验角色/权限名称都是非空字符串
    inline void EnsureValidNames(const std::vector<std::string>& names, const char* kind)
    {
        for (const std::string& name : names)
        {
            if (name.empty())
            {
                throw std::invalid_argument(std::string(kind) + " name must not be empty");
            }
        }
    }

    /// @brief 校验工厂方法收到的列表非空且名称合法
    inline std::vector<std::string> RequireNonEmptyNames(std::vector<std::string> names, const char* kind)
    {
        if (names.empty())
        {
            throw std::invalid_argument(std::string(kind) + " list must not be empty");
        }
        EnsureValidNames(names, kind);
        return names;
    }
} // namespace acl::detail
