/// @file        main.cpp
/// @brief       ACL 组件示例与测试样例：登记规则、构造主体、输出判定结果
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027
///
/// 输出协议（供 test/test_acl.py 做黑盒校验）：
///   ACL_CASE <name>                                       --list 列出的场景名
///   ACL_RESULT case=<name> decision=<...> reason=<...>    --case / 全量运行的判定结果
///   ACL_ERROR <message>                                   非法参数或异常（退出码非 0）

#include "Acl.h"
#include "Utils.h"

#include <exception>
#include <string>
#include <utility>
#include <vector>

namespace
{
    /// @brief 构造调用主体，显式区分是否已认证
    acl::Subject MakeSubject(std::string id, bool authenticated, std::vector<std::string> roles = {},
                             std::vector<std::string> permissions = {})
    {
        acl::Subject subject;
        subject.id = std::move(id);
        subject.authenticated = authenticated;
        subject.roles = std::move(roles);
        subject.permissions = std::move(permissions);
        return subject;
    }

    /// @brief 建立示例规则表；removePublicRule=true 时额外演示 removeRule
    acl::Acl BuildPolicy(bool removePublicRule = false)
    {
        acl::Acl policy;

        policy.addRule("health.check", acl::Requirement::publicAccess());
        policy.addRule("profile.view", acl::Requirement::authenticatedOnly());
        policy.addRule("course.edit", acl::Requirement::anyPermission({"course.edit"}));
        policy.addRule("report.export", acl::Requirement::allPermissions({"report.read", "report.export"}));
        policy.addRule("admin.users.list", acl::Requirement::anyRole({"admin", "operator"}));
        policy.addRule("audit.review", acl::Requirement::allRoles({"auditor", "security"}));

        // 角色与权限两个维度之间是 AND：既要有 finance 角色，也要有 billing.refund 权限
        acl::Requirement refund = acl::Requirement::anyRole({"finance"});
        refund.permissions = {"billing.refund"};
        policy.addRule("billing.refund", refund);

        // 同一 action 再次 addRule 会覆盖旧规则，这里后一条生效
        policy.addRule("course.archive", acl::Requirement::anyPermission({"course.archive.legacy"}));
        policy.addRule("course.archive", acl::Requirement::anyPermission({"course.archive"}));

        if (removePublicRule)
        {
            policy.removeRule("health.check");
        }
        return policy;
    }

    /// @brief 单个演示场景
    struct Scenario
    {
        std::string name;
        std::string action;
        acl::Subject subject;
        bool removePublicRule = false;
    };

    /// @brief 构造全部场景：覆盖公开、登录、角色/权限的 Any/All、维度组合、覆盖规则、删除规则、默认拒绝
    std::vector<Scenario> BuildScenarios()
    {
        return {
            {"public_anonymous", "health.check", MakeSubject("anonymous", false)},
            {"protected_anonymous", "profile.view", MakeSubject("anonymous", false)},
            {"unauthenticated_even_with_permission", "course.edit",
             MakeSubject("u-anon", false, {}, {"course.edit"})},
            {"authenticated_without_permissions", "profile.view", MakeSubject("u-1001", true)},
            {"any_permission_allowed", "course.edit", MakeSubject("u-1002", true, {}, {"course.edit"})},
            {"any_permission_missing", "course.edit", MakeSubject("u-1003", true, {}, {"course.view"})},
            {"all_permissions_allowed", "report.export",
             MakeSubject("u-1004", true, {}, {"report.export", "report.read"})},
            {"all_permissions_partial", "report.export", MakeSubject("u-1005", true, {}, {"report.read"})},
            {"any_role_allowed", "admin.users.list", MakeSubject("u-1006", true, {"operator"})},
            {"any_role_missing", "admin.users.list", MakeSubject("u-1007", true, {"student"})},
            {"all_roles_allowed", "audit.review", MakeSubject("u-1008", true, {"security", "auditor"})},
            {"all_roles_partial", "audit.review", MakeSubject("u-1009", true, {"auditor"})},
            {"role_and_permission_allowed", "billing.refund",
             MakeSubject("u-1010", true, {"finance"}, {"billing.refund"})},
            {"role_and_permission_missing_permission", "billing.refund",
             MakeSubject("u-1011", true, {"finance"})},
            {"role_and_permission_missing_role", "billing.refund",
             MakeSubject("u-1012", true, {}, {"billing.refund"})},
            {"role_does_not_imply_permission", "course.edit", MakeSubject("u-1013", true, {"admin"})},
            {"permission_is_case_sensitive", "course.edit", MakeSubject("u-1014", true, {}, {"Course.Edit"})},
            {"unknown_action_fail_closed", "unknown.action", MakeSubject("u-1015", true, {}, {"*"})},
            {"replaced_rule_old_permission_denied", "course.archive",
             MakeSubject("u-1016", true, {}, {"course.archive.legacy"})},
            {"replaced_rule_new_permission_allowed", "course.archive",
             MakeSubject("u-1017", true, {}, {"course.archive"})},
            {"removed_rule_fail_closed", "health.check", MakeSubject("anonymous", false), true},
        };
    }

    /// @brief 运行一个场景，并用 Utils 统一输出打印机器可解析的标记
    void PrintResult(const Scenario& scenario)
    {
        const acl::Acl policy = BuildPolicy(scenario.removePublicRule);
        const acl::Result result = policy.check(scenario.action, scenario.subject);
        Utils::Out::Release::outMsg("ACL_RESULT case=" + scenario.name +
                                    " decision=" + acl::toString(result.decision) + " reason=" + result.reason);
    }

    /// @brief 运行指定场景；不存在时打印 ACL_ERROR 并返回 2
    int RunOne(const std::vector<Scenario>& scenarios, const std::string& name)
    {
        for (const Scenario& scenario : scenarios)
        {
            if (scenario.name == name)
            {
                PrintResult(scenario);
                return 0;
            }
        }
        Utils::Out::Release::outErr("ACL_ERROR unknown case: " + name);
        return 2;
    }

    /// @brief 打印命令行用法
    void PrintUsage()
    {
        Utils::Out::Release::outMsg("用法: acl_example [--list | --case <name> | --help]");
        Utils::Out::Release::outMsg("  不带参数      运行全部示例场景");
        Utils::Out::Release::outMsg("  --list        每行输出一个场景名：ACL_CASE <name>");
        Utils::Out::Release::outMsg("  --case <name> 运行指定场景，输出 ACL_RESULT 标记");
        Utils::Out::Release::outMsg("  --help        显示本帮助");
    }
} // namespace

int main(int argc, char** argv)
{
    // 使用 vcpkg 的 jyoushitou-utils：初始化统一日志，并收敛为便于测试解析的同步纯消息输出
    Utils::init();
    Utils::Out::Conn::setLogFields(Utils::Out::Conn::LogField::Message);
    Utils::Out::Conn::setLogQueueEnabled(false);

    try
    {
        const std::vector<Scenario> scenarios = BuildScenarios();
        if (argc == 1)
        {
            for (const Scenario& scenario : scenarios)
            {
                PrintResult(scenario);
            }
            return 0;
        }

        const std::string option(argv[1]);
        if (option == "--list")
        {
            if (argc != 2)
            {
                Utils::Out::Release::outErr("ACL_ERROR --list does not accept extra arguments");
                return 2;
            }
            for (const Scenario& scenario : scenarios)
            {
                Utils::Out::Release::outMsg("ACL_CASE " + scenario.name);
            }
            return 0;
        }
        if (option == "--case")
        {
            if (argc != 3)
            {
                Utils::Out::Release::outErr("ACL_ERROR --case requires exactly one scenario name");
                return 2;
            }
            return RunOne(scenarios, argv[2]);
        }
        if (option == "--help" || option == "-h")
        {
            if (argc != 2)
            {
                Utils::Out::Release::outErr("ACL_ERROR --help does not accept extra arguments");
                return 2;
            }
            PrintUsage();
            return 0;
        }

        Utils::Out::Release::outErr("ACL_ERROR unknown option: " + option);
        return 2;
    }
    catch (const std::exception& error)
    {
        Utils::Out::Release::outErr(std::string("ACL_ERROR ") + error.what());
        return 1;
    }
}
