/// @file        Acl.h
/// @brief       通用访问控制列表（ACL）：按动作匹配规则并判定主体是否放行
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027

#pragma once

#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// 随源码提供的导出宏头：静态库时 ACL_API 为空，动态库时提供导入导出修饰
#include "AclExport.h"

namespace acl
{
    /// @brief 鉴权结论
    /// @details 只表达 ACL 自身能判断的三类结论。账号锁定/停用/删除、权限集获取失败、
    ///          数据范围判定等属于认证或业务服务，调用方应在构造 Subject 之前处理，
    ///          并按自己的协议（例如 HTTP 401/403/423/503）做映射。
    enum class Decision
    {
        Allow,           ///< 放行
        Unauthenticated, ///< 动作需要认证，但主体尚未通过认证
        Forbidden        ///< 主体已认证但缺少角色/权限，或动作没有登记规则（默认拒绝）
    };

    /// @brief 判定结论转字符串：Allow / Unauthenticated / Forbidden
    /// @param[in] decision 判定结论
    /// @return 静态字符串，未知枚举值返回 Unknown
    ACL_API const char* toString(Decision decision) noexcept;

    /// @brief 同一维度内多个角色名/权限名的匹配方式
    enum class MatchMode
    {
        AnyOf, ///< 至少命中一个即满足
        AllOf  ///< 必须全部命中
    };

    /// @brief 一个动作的访问要求
    /// @details 规则语义：
    ///          1. require_authentication=false 表示公开动作，此时 roles/permissions 必须为空；
    ///          2. 需要认证时，roles 与 permissions 若同时配置则两个维度都要满足（维度之间是 AND）；
    ///          3. 每个维度内按 role_match / permission_match 做 AnyOf 或 AllOf；
    ///          4. 角色或权限列表为空表示不限制该维度；名称精确匹配、区分大小写；
    ///          5. 角色不会自动展开为权限，调用方需要先把角色对应的权限码放进 Subject::permissions。
    struct Requirement
    {
        bool require_authentication = true;               ///< 是否要求已认证
        std::vector<std::string> roles;                   ///< 需要的角色名
        MatchMode role_match = MatchMode::AnyOf;          ///< 角色匹配方式
        std::vector<std::string> permissions;             ///< 需要的权限码
        MatchMode permission_match = MatchMode::AnyOf;    ///< 权限匹配方式

        /// @brief 公开动作：不要求认证，也不检查角色/权限
        ACL_API static Requirement publicAccess();

        /// @brief 只需登录：任何已认证主体都可访问
        ACL_API static Requirement authenticatedOnly();

        /// @brief 命中任意一个角色即可
        /// @param[in] roles 角色名列表，不能为空且名称不能为空字符串
        /// @throws std::invalid_argument 列表为空或包含空名称
        ACL_API static Requirement anyRole(std::vector<std::string> roles);

        /// @brief 必须命中全部角色
        /// @param[in] roles 角色名列表，不能为空且名称不能为空字符串
        /// @throws std::invalid_argument 列表为空或包含空名称
        ACL_API static Requirement allRoles(std::vector<std::string> roles);

        /// @brief 命中任意一个权限码即可
        /// @param[in] permissions 权限码列表，不能为空且名称不能为空字符串
        /// @throws std::invalid_argument 列表为空或包含空名称
        ACL_API static Requirement anyPermission(std::vector<std::string> permissions);

        /// @brief 必须命中全部权限码
        /// @param[in] permissions 权限码列表，不能为空且名称不能为空字符串
        /// @throws std::invalid_argument 列表为空或包含空名称
        ACL_API static Requirement allPermissions(std::vector<std::string> permissions);
    };

    /// @brief 调用主体
    /// @details ACL 只使用已经提供给它的身份与权限数据，不负责验签、查询权限集或缓存。
    struct Subject
    {
        std::string id;                         ///< 主体标识，仅用于调用方关联与调试日志，不参与匹配
        bool authenticated = false;             ///< 是否已通过认证
        std::vector<std::string> roles;         ///< 已展开的角色名
        std::vector<std::string> permissions;   ///< 已展开的权限码
    };

    /// @brief 一次鉴权的结果
    struct Result
    {
        Decision decision = Decision::Forbidden; ///< 判定结论，默认按拒绝处理
        std::string reason;                      ///< 允许或拒绝的可读原因，可直接填入错误详情

        /// @brief 是否放行
        bool allowed() const noexcept
        {
            return decision == Decision::Allow;
        }

        /// @brief 是否放行（便于 if (result) 写法）
        explicit operator bool() const noexcept
        {
            return allowed();
        }
    };

    /// @brief 通用 ACL 规则引擎
    /// @details 规则以字符串 action 为键，和命令号、HTTP 路由、Protobuf 无关。
    ///          未登记规则的 action 一律拒绝（fail-closed）；addRule 对同一 action 做覆盖。
    /// @note 多线程约定：配置完成后，只读的 check/hasRule 可以被多个线程并发调用；
    ///       addRule/removeRule/clear 不得与其它操作并发执行，运行时更新规则需由调用方加锁。
    class Acl
    {
    public:
        Acl() = default;
        Acl(const Acl&) = default;
        Acl(Acl&&) noexcept = default;
        Acl& operator=(const Acl&) = default;
        Acl& operator=(Acl&&) noexcept = default;
        ~Acl() = default;

        /// @brief 登记或覆盖一个动作的访问要求
        /// @param[in] action      动作名，不能为空
        /// @param[in] requirement 访问要求
        /// @throws std::invalid_argument action 为空、名称列表含空字符串、匹配方式非法，
        ///         或公开规则同时配置了角色/权限
        ACL_API void addRule(std::string action, Requirement requirement);

        /// @brief 移除一个动作的规则
        /// @param[in] action 动作名
        /// @return 确实移除返回 true，规则不存在返回 false
        ACL_API bool removeRule(std::string_view action);

        /// @brief 是否存在指定动作的规则
        /// @param[in] action 动作名
        ACL_API bool hasRule(std::string_view action) const;

        /// @brief 清空全部规则
        ACL_API void clear() noexcept;

        /// @brief 判定一个主体能否执行指定动作
        /// @param[in] action  动作名
        /// @param[in] subject 已收集好身份、角色、权限码的调用主体
        /// @return 判定结论与原因；动作未登记时返回 Forbidden
        ACL_API Result check(std::string_view action, const Subject& subject) const;

    private:
        std::unordered_map<std::string, Requirement> rules_;
    };
} // namespace acl
