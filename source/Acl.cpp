/// @file        Acl.cpp
/// @brief       通用访问控制列表（ACL）实现
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027

#include "Acl.h"

#include <algorithm>
#include <cstddef>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "AclDetail.h"
#include "Utils.h"

namespace acl
{
    namespace
    {
        /// @brief 通配符匹配：只支持 `*`（匹配任意长度字符，包括空串），区分大小写
        bool WildcardMatch(std::string_view pattern, std::string_view text) noexcept
        {
            std::size_t pattern_index = 0;
            std::size_t text_index = 0;
            std::size_t star_index = std::string_view::npos;
            std::size_t retry_index = 0;

            while (text_index < text.size())
            {
                if (pattern_index < pattern.size() && pattern[pattern_index] == text[text_index])
                {
                    ++pattern_index;
                    ++text_index;
                }
                else if (pattern_index < pattern.size() && pattern[pattern_index] == '*')
                {
                    star_index = pattern_index;
                    ++pattern_index;
                    retry_index = text_index;
                }
                else if (star_index != std::string_view::npos)
                {
                    pattern_index = star_index + 1;
                    ++retry_index;
                    text_index = retry_index;
                }
                else
                {
                    return false;
                }
            }
            while (pattern_index < pattern.size() && pattern[pattern_index] == '*')
            {
                ++pattern_index;
            }
            return pattern_index == pattern.size();
        }

        /// @brief 规则要求名称与主体拥有名称是否匹配（支持双向 `*` 通配，区分大小写）
        bool NameMatches(std::string_view required, std::string_view owned) noexcept
        {
            if (required.empty() || owned.empty())
            {
                return false;
            }
            if (required == owned)
            {
                return true;
            }
            if (required.find('*') != std::string_view::npos && WildcardMatch(required, owned))
            {
                return true;
            }
            if (owned.find('*') != std::string_view::npos && WildcardMatch(owned, required))
            {
                return true;
            }
            return false;
        }

        /// @brief 主体是否拥有能匹配规则要求的名称
        bool ContainsName(const std::vector<std::string>& owned, std::string_view required) noexcept
        {
            return std::any_of(owned.begin(), owned.end(), [required](const std::string& value) {
                return NameMatches(required, value);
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

    Acl::Acl() = default;

    Acl::~Acl() = default;

    Acl::Acl(const Acl& other)
    {
        std::shared_lock<std::shared_mutex> lock(other.rules_mutex_);
        rules_ = other.rules_;
    }

    Acl::Acl(Acl&& other) noexcept
    {
        std::unique_lock<std::shared_mutex> lock(other.rules_mutex_);
        rules_ = std::move(other.rules_);
    }

    Acl& Acl::operator=(const Acl& other)
    {
        if (this != &other)
        {
            std::scoped_lock lock(rules_mutex_, other.rules_mutex_);
            rules_ = other.rules_;
        }
        return *this;
    }

    Acl& Acl::operator=(Acl&& other) noexcept
    {
        if (this != &other)
        {
            std::scoped_lock lock(rules_mutex_, other.rules_mutex_);
            rules_ = std::move(other.rules_);
        }
        return *this;
    }

    void Acl::addRule(std::string action, Requirement requirement)
    {
        if (action.empty())
        {
            throw std::invalid_argument("action must not be empty");
        }
        if (!detail::IsValidMatchMode(requirement.role_match) ||
            !detail::IsValidMatchMode(requirement.permission_match))
        {
            throw std::invalid_argument("invalid match mode");
        }
        detail::EnsureValidNames(requirement.roles, "role");
        detail::EnsureValidNames(requirement.permissions, "permission");
        if (!requirement.require_authentication &&
            (!requirement.roles.empty() || !requirement.permissions.empty()))
        {
            throw std::invalid_argument("a public rule must not require roles or permissions");
        }

        UTILS_DEBUG_LOG("ACL 已登记规则: " + action);
        std::unique_lock<std::shared_mutex> lock(rules_mutex_);
        rules_.insert_or_assign(std::move(action), std::move(requirement));
    }

    bool Acl::removeRule(std::string_view action)
    {
        const std::string key(action);
        bool removed = false;
        {
            std::unique_lock<std::shared_mutex> lock(rules_mutex_);
            removed = rules_.erase(key) != 0;
        }
        if (removed)
        {
            UTILS_DEBUG_LOG("ACL 已移除规则: " + key);
        }
        return removed;
    }

    bool Acl::hasRule(std::string_view action) const
    {
        std::shared_lock<std::shared_mutex> lock(rules_mutex_);
        return rules_.find(std::string(action)) != rules_.end();
    }

    void Acl::clear() noexcept
    {
        std::unique_lock<std::shared_mutex> lock(rules_mutex_);
        rules_.clear();
    }

    std::size_t Acl::ruleCount() const
    {
        std::shared_lock<std::shared_mutex> lock(rules_mutex_);
        return rules_.size();
    }

    std::vector<std::string> Acl::actions() const
    {
        std::shared_lock<std::shared_mutex> lock(rules_mutex_);
        std::vector<std::string> names;
        names.reserve(rules_.size());
        for (const auto& entry : rules_)
        {
            names.push_back(entry.first);
        }
        lock.unlock();
        std::sort(names.begin(), names.end());
        return names;
    }

    std::optional<Requirement> Acl::findRule(std::string_view action) const
    {
        std::shared_lock<std::shared_mutex> lock(rules_mutex_);
        const auto rule = rules_.find(std::string(action));
        if (rule == rules_.end())
        {
            return std::nullopt;
        }
        return rule->second;
    }

    Result Acl::check(std::string_view action, const Subject& subject) const
    {
        Result result;
        {
            std::shared_lock<std::shared_mutex> lock(rules_mutex_);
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
                             !IsSatisfied(requirement.permission_match, requirement.permissions,
                                          subject.permissions, missing))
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
        }

        if (!result.allowed())
        {
            UTILS_DEBUG_LOG("ACL 拒绝主体 " + subject.id + " 执行 " + std::string(action) + ": " + result.reason);
        }
        return result;
    }
} // namespace acl
