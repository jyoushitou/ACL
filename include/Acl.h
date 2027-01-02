/// @file        Acl.h
/// @brief       通用访问控制列表（ACL）：按动作匹配规则并判定主体是否放行
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027

#pragma once

#include <cstddef>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// 随源码提供的导出宏头：静态库时 ACL_API 为空，动态库时提供导入导出修饰
#include "AclExport.h"
#include "AclTypes.h"

namespace acl
{
    /// @brief 通用 ACL 规则引擎
    /// @details 规则以字符串 action 为键，不依赖具体协议、框架或命令编号。
    ///          未登记规则的 action 一律拒绝（fail-closed）；addRule 对同一 action 做覆盖。
    /// @note 线程安全：读取接口使用共享锁，addRule/removeRule/clear/loadFrom* 使用独占锁，
    ///       可以在运行时由一个线程重载规则，其它线程继续执行 check。拷贝/移动会加锁获取快照。
    class Acl
    {
    public:
        ACL_API Acl();
        ACL_API ~Acl();
        ACL_API Acl(const Acl& other);
        ACL_API Acl(Acl&& other) noexcept;
        ACL_API Acl& operator=(const Acl& other);
        ACL_API Acl& operator=(Acl&& other) noexcept;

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

        /// @brief 当前已登记的规则数量
        ACL_API std::size_t ruleCount() const;

        /// @brief 返回当前全部动作名的有序快照（按字典序）
        ACL_API std::vector<std::string> actions() const;

        /// @brief 查询一个动作的访问要求副本
        /// @param[in] action 动作名
        /// @return 存在时返回要求副本，不存在返回 std::nullopt
        ACL_API std::optional<Requirement> findRule(std::string_view action) const;

        /// @brief 判定一个主体能否执行指定动作
        /// @param[in] action  动作名
        /// @param[in] subject 已收集好身份、角色、权限码的调用主体
        /// @return 判定结论与原因；动作未登记时返回 Forbidden
        ACL_API Result check(std::string_view action, const Subject& subject) const;

        /// @brief 从 JSON 文件加载规则
        /// @details JSON 根必须是规则对象数组，字段包括 action（必填）、require_authentication、
        ///          roles、role_match、permissions、permission_match，格式详见 README。
        ///          成功后原子替换当前规则（空数组得到空规则表）；失败时当前规则保持不变。
        ///          可在运行时重载，读取线程无需额外加锁。
        /// @param[in] path 规则文件路径
        /// @param[out] error 可选，失败原因
        /// @return 成功 true，失败 false
        ACL_API bool loadFromJsonFile(const std::string& path, std::string* error = nullptr);

        /// @brief 从文本文件加载规则
        /// @details 每行一条规则：`<action> public`、`<action> authenticated`、
        ///          `role:any|all <role...>`、`permission:any|all <permission...>`，角色和权限子句可组合。
        ///          成功后原子替换当前规则（空文件得到空规则表）；失败时当前规则保持不变。
        ///          可在运行时重载，读取线程无需额外加锁。
        /// @param[in] path 规则文件路径
        /// @param[out] error 可选，失败原因
        /// @return 成功 true，失败 false
        ACL_API bool loadFromTextFile(const std::string& path, std::string* error = nullptr);

        /// @brief 按扩展名自动选择格式从文件加载规则
        /// @details `.json` 按 JSON 解析；`.txt` / `.text` 按文本解析（扩展名不区分大小写）。
        ///          成功后原子替换当前规则；失败时当前规则保持不变。
        ///          可在运行时重载，读取线程无需额外加锁。
        /// @param[in] path 规则文件路径
        /// @param[out] error 可选，失败原因
        /// @return 成功 true，失败 false
        ACL_API bool loadFromFile(const std::string& path, std::string* error = nullptr);

    private:
        mutable std::shared_mutex rules_mutex_;
        std::unordered_map<std::string, Requirement> rules_;
    };
} // namespace acl
