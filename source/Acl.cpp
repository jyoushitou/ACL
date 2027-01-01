/// @file        Acl.cpp
/// @brief       通用访问控制列表（ACL）实现
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027

#include "Acl.h"

#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <utility>

#include "Utils.h"

namespace acl
{
    namespace
    {
        /// @brief 检查匹配方式是否为已定义的值
        bool IsValidMatchMode(MatchMode mode) noexcept
        {
            return mode == MatchMode::AnyOf || mode == MatchMode::AllOf;
        }

        /// @brief 校验角色/权限名称都是非空字符串
        void EnsureValidNames(const std::vector<std::string>& names, const char* kind)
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
        std::vector<std::string> RequireNonEmptyNames(std::vector<std::string> names, const char* kind)
        {
            if (names.empty())
            {
                throw std::invalid_argument(std::string(kind) + " list must not be empty");
            }
            EnsureValidNames(names, kind);
            return names;
        }

        /// @brief 主体是否拥有指定名称（精确、区分大小写）
        bool ContainsName(const std::vector<std::string>& owned, std::string_view required) noexcept
        {
            return std::any_of(owned.begin(), owned.end(), [required](const std::string& value) {
                return value.size() == required.size() &&
                       std::equal(value.begin(), value.end(), required.begin());
            });
        }

        /// @brief 计算缺失的名称并判断是否满足要求
        /// @param[in]  mode      AnyOf / AllOf
        /// @param[in]  required  规则要求列表
        /// @param[in]  owned     主体拥有的列表
        /// @param[out] missing   缺失的名称；AnyOf 且无任何命中时为全部要求名称
        /// @return 满足返回 true
        bool IsSatisfied(MatchMode mode, const std::vector<std::string>& required,
                         const std::vector<std::string>& owned, std::vector<std::string>& missing)
        {
            missing.clear();
            for (const std::string& name : required)
            {
                if (!ContainsName(owned, name))
                {
                    missing.push_back(name);
                }
            }
            if (required.empty())
            {
                return true;
            }
            if (mode == MatchMode::AnyOf)
            {
                return missing.size() < required.size();
            }
            return missing.empty();
        }

        /// @brief 用逗号拼接名称
        std::string JoinNames(const std::vector<std::string>& names)
        {
            std::string text;
            for (std::size_t index = 0; index < names.size(); ++index)
            {
                if (index != 0)
                {
                    text += ", ";
                }
                text += names[index];
            }
            return text;
        }

        /// @brief 生成缺少角色/权限时的原因文本
        std::string MissingReason(const char* kind, MatchMode mode, const std::vector<std::string>& missing)
        {
            std::string reason = "missing ";
            reason += (mode == MatchMode::AnyOf) ? "any of required " : "required ";
            reason += kind;
            reason += "s: ";
            reason += JoinNames(missing);
            return reason;
        }

        /// @brief 生成放行时的原因文本
        const char* AllowReason(const Requirement& requirement) noexcept
        {
            const bool has_roles = !requirement.roles.empty();
            const bool has_permissions = !requirement.permissions.empty();
            if (has_roles && has_permissions)
            {
                return "role and permission requirements satisfied";
            }
            if (has_roles)
            {
                return "role requirements satisfied";
            }
            if (has_permissions)
            {
                return "permission requirements satisfied";
            }
            return "authenticated access";
        }
    } // namespace

    const char* toString(Decision decision) noexcept
    {
        switch (decision)
        {
        case Decision::Allow:
            return "Allow";
        case Decision::Unauthenticated:
            return "Unauthenticated";
        case Decision::Forbidden:
            return "Forbidden";
        }
        return "Unknown";
    }

    Requirement Requirement::publicAccess()
    {
        Requirement requirement;
        requirement.require_authentication = false;
        return requirement;
    }

    Requirement Requirement::authenticatedOnly()
    {
        return Requirement{};
    }

    Requirement Requirement::anyRole(std::vector<std::string> roles)
    {
        Requirement requirement;
        requirement.roles = RequireNonEmptyNames(std::move(roles), "role");
        requirement.role_match = MatchMode::AnyOf;
        return requirement;
    }

    Requirement Requirement::allRoles(std::vector<std::string> roles)
    {
        Requirement requirement;
        requirement.roles = RequireNonEmptyNames(std::move(roles), "role");
        requirement.role_match = MatchMode::AllOf;
        return requirement;
    }

    Requirement Requirement::anyPermission(std::vector<std::string> permissions)
    {
        Requirement requirement;
        requirement.permissions = RequireNonEmptyNames(std::move(permissions), "permission");
        requirement.permission_match = MatchMode::AnyOf;
        return requirement;
    }

    Requirement Requirement::allPermissions(std::vector<std::string> permissions)
    {
        Requirement requirement;
        requirement.permissions = RequireNonEmptyNames(std::move(permissions), "permission");
        requirement.permission_match = MatchMode::AllOf;
        return requirement;
    }

    void Acl::addRule(std::string action, Requirement requirement)
    {
        if (action.empty())
        {
            throw std::invalid_argument("action must not be empty");
        }
        if (!IsValidMatchMode(requirement.role_match) || !IsValidMatchMode(requirement.permission_match))
        {
            throw std::invalid_argument("invalid match mode");
        }
        EnsureValidNames(requirement.roles, "role");
        EnsureValidNames(requirement.permissions, "permission");
        if (!requirement.require_authentication &&
            (!requirement.roles.empty() || !requirement.permissions.empty()))
        {
            throw std::invalid_argument("a public rule must not require roles or permissions");
        }

        UTILS_DEBUG_LOG("ACL 已登记规则: " + action);
        rules_.insert_or_assign(std::move(action), std::move(requirement));
    }

    bool Acl::removeRule(std::string_view action)
    {
        const std::string key(action);
        const bool removed = rules_.erase(key) != 0;
        if (removed)
        {
            UTILS_DEBUG_LOG("ACL 已移除规则: " + key);
        }
        return removed;
    }

    bool Acl::hasRule(std::string_view action) const
    {
        return rules_.find(std::string(action)) != rules_.end();
    }

    void Acl::clear() noexcept
    {
        rules_.clear();
    }

    Result Acl::check(std::string_view action, const Subject& subject) const
    {
        Result result;
        const auto rule = rules_.find(std::string(action));
        if (rule == rules_.end())
        {
            result.decision = Decision::Forbidden;
            result.reason = "no rule registered for action: " + std::string(action);
        }
        else
        {
            const Requirement& requirement = rule->second;
            if (!requirement.require_authentication)
            {
                result.decision = Decision::Allow;
                result.reason = "public access";
            }
            else if (!subject.authenticated)
            {
                result.decision = Decision::Unauthenticated;
                result.reason = "authentication required";
            }
            else
            {
                std::vector<std::string> missing;
                if (!requirement.roles.empty() &&
                    !IsSatisfied(requirement.role_match, requirement.roles, subject.roles, missing))
                {
                    result.decision = Decision::Forbidden;
                    result.reason = MissingReason("role", requirement.role_match, missing);
                }
                else if (!requirement.permissions.empty() &&
                         !IsSatisfied(requirement.permission_match, requirement.permissions, subject.permissions,
                                      missing))
                {
                    result.decision = Decision::Forbidden;
                    result.reason = MissingReason("permission", requirement.permission_match, missing);
                }
                else
                {
                    result.decision = Decision::Allow;
                    result.reason = AllowReason(requirement);
                }
            }
        }

        if (!result.allowed())
        {
            UTILS_DEBUG_LOG("ACL 拒绝主体 " + subject.id + " 执行 " + std::string(action) + ": " + result.reason);
        }
        return result;
    }
} // namespace acl
