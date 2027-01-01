/// @file        AclTypes.cpp
/// @brief       ACL 公共类型实现：判定结论转字符串与访问要求工厂
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027

#include "AclTypes.h"

#include <utility>

#include "AclDetail.h"

namespace acl
{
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
        requirement.roles = detail::RequireNonEmptyNames(std::move(roles), "role");
        requirement.role_match = MatchMode::AnyOf;
        return requirement;
    }

    Requirement Requirement::allRoles(std::vector<std::string> roles)
    {
        Requirement requirement;
        requirement.roles = detail::RequireNonEmptyNames(std::move(roles), "role");
        requirement.role_match = MatchMode::AllOf;
        return requirement;
    }

    Requirement Requirement::anyPermission(std::vector<std::string> permissions)
    {
        Requirement requirement;
        requirement.permissions = detail::RequireNonEmptyNames(std::move(permissions), "permission");
        requirement.permission_match = MatchMode::AnyOf;
        return requirement;
    }

    Requirement Requirement::allPermissions(std::vector<std::string> permissions)
    {
        Requirement requirement;
        requirement.permissions = detail::RequireNonEmptyNames(std::move(permissions), "permission");
        requirement.permission_match = MatchMode::AllOf;
        return requirement;
    }
} // namespace acl
