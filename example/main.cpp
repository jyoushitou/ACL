/// @file        main.cpp
/// @brief       ACL 组件示例与测试样例：登记规则、构造主体、输出判定结果
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027
///
/// 输出协议（供 test/test_acl.py 做黑盒校验）：
///   ACL_CASE <name>                                       --list 列出的场景名
///   ACL_RESULT case=<name> decision=<...> reason=<...>    --case / 全量运行的判定结果
///   ACL_INFO rules=<n>                                    --info 规则数量
///   ACL_ACTION <name>                                     --info 按字典序输出动作名
///   ACL_STRESS_OK checks=<n> reloads=<n>                  --stress --rules <path> 并发重载结果
///   ACL_ERROR <message>                                   非法参数或异常（退出码非 0）

#include "Acl.h"
#include "Utils.h"

#include <atomic>
#include <cstddef>
#include <exception>
#include <string>
#include <thread>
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

        // 通配符规则：规则侧 `course.*`、主体侧 `reports.*` / `*` 都可以参与匹配
        policy.addRule("course.manage", acl::Requirement::anyPermission({"course.*"}));
        policy.addRule("reports.view", acl::Requirement::anyPermission({"reports.view"}));
        policy.addRule("ops.restart", acl::Requirement::anyRole({"ops.*"}));
        policy.addRule("admin.secret", acl::Requirement::anyPermission({"admin.secret"}));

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
            {"wildcard_required_permission_allowed", "course.manage",
             MakeSubject("u-1018", true, {}, {"course.edit"})},
            {"wildcard_required_permission_missing", "course.manage",
             MakeSubject("u-1019", true, {}, {"lesson.edit"})},
            {"wildcard_owned_permission_allowed", "reports.view",
             MakeSubject("u-1020", true, {}, {"reports.*"})},
            {"wildcard_owned_role_allowed", "ops.restart", MakeSubject("u-1021", true, {"ops.*"})},
            {"wildcard_super_permission_allowed", "admin.secret",
             MakeSubject("u-1022", true, {}, {"*"})},
        };
    }

    /// @brief 运行一个场景，并用 Utils 统一输出打印机器可解析的标记
    void PrintResult(const Scenario& scenario, const acl::Acl& policy)
    {
        const acl::Result result = policy.check(scenario.action, scenario.subject);
        Utils::Out::Release::outMsg("ACL_RESULT case=" + scenario.name +
                                    " decision=" + acl::toString(result.decision) + " reason=" + result.reason);
    }

    /// @brief 命令行选项
    struct Options
    {
        enum class Mode
        {
            RunAll,
            RunCase,
            List,
            Info,
            Stress,
            Help
        };

        Mode mode = Mode::RunAll;
        std::string case_name;
        std::string rules_path;
        bool rules_specified = false;
    };

    /// @brief 解析命令行选项；--rules 可单独使用或与 --case 组合
    bool ParseOptions(int argc, char** argv, Options& options, std::string& error)
    {
        bool mode_specified = false;
        for (int index = 1; index < argc; ++index)
        {
            const std::string argument(argv[index]);
            if (argument == "--rules")
            {
                if (options.rules_specified)
                {
                    error = "--rules specified more than once";
                    return false;
                }
                if (index + 1 >= argc)
                {
                    error = "--rules requires a file path";
                    return false;
                }
                options.rules_path = argv[++index];
                options.rules_specified = true;
            }
            else if (argument == "--case")
            {
                if (mode_specified)
                {
                    error = "--case cannot be combined with another mode";
                    return false;
                }
                if (index + 1 >= argc)
                {
                    error = "--case requires exactly one scenario name";
                    return false;
                }
                options.mode = Options::Mode::RunCase;
                options.case_name = argv[++index];
                mode_specified = true;
            }
            else if (argument == "--list")
            {
                if (mode_specified)
                {
                    error = "--list cannot be combined with another mode";
                    return false;
                }
                options.mode = Options::Mode::List;
                mode_specified = true;
            }
            else if (argument == "--info")
            {
                if (mode_specified)
                {
                    error = "--info cannot be combined with another mode";
                    return false;
                }
                options.mode = Options::Mode::Info;
                mode_specified = true;
            }
            else if (argument == "--stress")
            {
                if (mode_specified)
                {
                    error = "--stress cannot be combined with another mode";
                    return false;
                }
                options.mode = Options::Mode::Stress;
                mode_specified = true;
            }
            else if (argument == "--help" || argument == "-h")
            {
                if (mode_specified)
                {
                    error = "--help cannot be combined with another mode";
                    return false;
                }
                options.mode = Options::Mode::Help;
                mode_specified = true;
            }
            else
            {
                error = "unknown option: " + argument;
                return false;
            }
        }
        if (options.rules_specified &&
            (options.mode == Options::Mode::List || options.mode == Options::Mode::Help))
        {
            error = "--rules can only be used when evaluating rules";
            return false;
        }
        if (options.mode == Options::Mode::Stress && !options.rules_specified)
        {
            error = "--stress requires --rules <path>";
            return false;
        }
        return true;
    }

    /// @brief 运行全部场景；loadedPolicy 非空时使用文件规则，否则使用每个场景的内置规则
    void PrintAll(const std::vector<Scenario>& scenarios, const acl::Acl* loadedPolicy)
    {
        for (const Scenario& scenario : scenarios)
        {
            if (loadedPolicy != nullptr)
            {
                PrintResult(scenario, *loadedPolicy);
                continue;
            }
            const acl::Acl policy = BuildPolicy(scenario.removePublicRule);
            PrintResult(scenario, policy);
        }
    }

    /// @brief 运行指定场景；不存在时打印 ACL_ERROR 并返回 2
    int RunOne(const std::vector<Scenario>& scenarios, const std::string& name, const acl::Acl* loadedPolicy)
    {
        for (const Scenario& scenario : scenarios)
        {
            if (scenario.name == name)
            {
                if (loadedPolicy != nullptr)
                {
                    PrintResult(scenario, *loadedPolicy);
                }
                else
                {
                    const acl::Acl policy = BuildPolicy(scenario.removePublicRule);
                    PrintResult(scenario, policy);
                }
                return 0;
            }
        }
        Utils::Out::Release::outErr("ACL_ERROR unknown case: " + name);
        return 2;
    }

    /// @brief 打印命令行用法
    void PrintUsage()
    {
        Utils::Out::Release::outMsg(
            "用法: acl_example [--rules <path>] [--list | --case <name> | --info | --stress | --help]");
        Utils::Out::Release::outMsg("  不带参数      运行全部示例场景");
        Utils::Out::Release::outMsg("  --rules <path> 从 .json / .txt / .text 加载规则后判定（替换内置规则）");
        Utils::Out::Release::outMsg("  --list        每行输出一个场景名：ACL_CASE <name>");
        Utils::Out::Release::outMsg("  --case <name> 运行指定场景，输出 ACL_RESULT 标记");
        Utils::Out::Release::outMsg("  --info        输出规则数量和按字典序排列的动作名");
        Utils::Out::Release::outMsg("  --stress      并发读取并重载 --rules 文件，输出 ACL_STRESS_OK 标记");
        Utils::Out::Release::outMsg("  --help        显示本帮助");
    }

    /// @brief 输出现有规则数量和动作名，演示 ruleCount / actions / findRule
    int PrintInfo(const acl::Acl& policy)
    {
        const std::vector<std::string> names = policy.actions();
        Utils::Out::Release::outMsg("ACL_INFO rules=" + std::to_string(policy.ruleCount()));
        for (const std::string& name : names)
        {
            if (!policy.findRule(name).has_value())
            {
                Utils::Out::Release::outErr("ACL_ERROR rule disappeared during info: " + name);
                return 1;
            }
            Utils::Out::Release::outMsg("ACL_ACTION " + name);
        }
        return 0;
    }

    /// @brief 并发压力测试：读取线程持续 check 和拷贝快照，主线程反复从文件原子重载规则
    int RunStress(acl::Acl& policy, const std::string& rules_path)
    {
        const acl::Subject anonymous = MakeSubject("stress-anonymous", false);
        std::atomic<bool> stop{false};
        std::atomic<bool> failed{false};
        std::atomic<std::size_t> checks{0};

        std::vector<std::thread> readers;
        readers.reserve(4);
        for (int index = 0; index < 4; ++index)
        {
            readers.emplace_back([&policy, &anonymous, &stop, &failed, &checks]() {
                while (!stop.load(std::memory_order_relaxed))
                {
                    const acl::Result result = policy.check("health.check", anonymous);
                    const acl::Acl snapshot = policy;
                    const acl::Result snapshot_result = snapshot.check("health.check", anonymous);
                    if (result.decision != acl::Decision::Allow ||
                        snapshot_result.decision != acl::Decision::Allow)
                    {
                        failed.store(true, std::memory_order_relaxed);
                        break;
                    }
                    checks.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }

        std::size_t reloads = 0;
        std::string reload_error;
        for (int index = 0; index < 50; ++index)
        {
            if (!policy.loadFromFile(rules_path, &reload_error))
            {
                failed.store(true, std::memory_order_relaxed);
                break;
            }
            ++reloads;
            std::this_thread::yield();
        }
        stop.store(true, std::memory_order_relaxed);
        for (std::thread& reader : readers)
        {
            reader.join();
        }

        if (failed.load(std::memory_order_relaxed))
        {
            Utils::Out::Release::outErr("ACL_ERROR stress failed" +
                                        (reload_error.empty() ? std::string() : ": " + reload_error));
            return 1;
        }
        Utils::Out::Release::outMsg("ACL_STRESS_OK checks=" + std::to_string(checks.load()) +
                                    " reloads=" + std::to_string(reloads));
        return 0;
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
        Options options;
        std::string option_error;
        if (!ParseOptions(argc, argv, options, option_error))
        {
            Utils::Out::Release::outErr("ACL_ERROR " + option_error);
            return 2;
        }

        const std::vector<Scenario> scenarios = BuildScenarios();
        if (options.mode == Options::Mode::Help)
        {
            PrintUsage();
            return 0;
        }
        if (options.mode == Options::Mode::List)
        {
            for (const Scenario& scenario : scenarios)
            {
                Utils::Out::Release::outMsg("ACL_CASE " + scenario.name);
            }
            return 0;
        }

        acl::Acl loaded_policy;
        const acl::Acl* loaded_policy_ptr = nullptr;
        if (options.rules_specified)
        {
            std::string load_error;
            if (!loaded_policy.loadFromFile(options.rules_path, &load_error))
            {
                Utils::Out::Release::outErr("ACL_ERROR " + load_error);
                return 2;
            }
            loaded_policy_ptr = &loaded_policy;
        }

        if (options.mode == Options::Mode::Info)
        {
            if (loaded_policy_ptr != nullptr)
            {
                return PrintInfo(*loaded_policy_ptr);
            }
            const acl::Acl built_in_policy = BuildPolicy();
            return PrintInfo(built_in_policy);
        }

        if (options.mode == Options::Mode::Stress)
        {
            return RunStress(loaded_policy, options.rules_path);
        }

        if (options.mode == Options::Mode::RunCase)
        {
            return RunOne(scenarios, options.case_name, loaded_policy_ptr);
        }
        PrintAll(scenarios, loaded_policy_ptr);
        return 0;
    }
    catch (const std::exception& error)
    {
        Utils::Out::Release::outErr(std::string("ACL_ERROR ") + error.what());
        return 1;
    }
}
