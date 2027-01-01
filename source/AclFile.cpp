/// @file        AclFile.cpp
/// @brief       从 JSON / 文本文件加载 ACL 规则（复用 jyoushitou-utils 的文件与 JSON 能力）
/// @author      jyoushitou
/// @date        2027-01-01
/// @copyright   Copyright (c) 2027

#include "Acl.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <exception>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "Utils.h"

namespace acl
{
    namespace
    {
        namespace Json = Utils::File::Json;

        /// @brief 写入失败原因并返回 false
        bool Fail(std::string* error, const std::string& message)
        {
            if (error != nullptr)
            {
                *error = message;
            }
            return false;
        }

        /// @brief ASCII 转小写（用于扩展名大小写无关判断）
        std::string ToLowerAscii(std::string text)
        {
            std::transform(text.begin(), text.end(), text.begin(), [](unsigned char character) {
                return static_cast<char>(std::tolower(character));
            });
            return text;
        }

        /// @brief 文本规则中的要求子句关键字
        bool IsClauseToken(const std::string& token)
        {
            return token == "public" || token == "authenticated" || token == "role:any" || token == "role:all" ||
                   token == "permission:any" || token == "permission:all";
        }

        /// @brief 解析一行文本规则
        /// @param[in]  line        去掉注释判断后的规则行
        /// @param[out] action      动作名
        /// @param[out] requirement 解析出的访问要求
        /// @param[out] error       失败原因
        /// @return 成功 true
        bool ParseTextRule(const std::string& line, std::string& action, Requirement& requirement,
                           std::string& error)
        {
            std::istringstream stream(line);
            std::vector<std::string> tokens;
            for (std::string token; stream >> token;)
            {
                tokens.push_back(std::move(token));
            }
            if (tokens.size() < 2)
            {
                error = "expected: <action> <requirement>";
                return false;
            }

            action = tokens[0];
            requirement = Requirement{};
            bool saw_clause = false;
            bool saw_role = false;
            bool saw_permission = false;

            std::size_t index = 1;
            while (index < tokens.size())
            {
                const std::string& token = tokens[index];
                if (token == "public" || token == "authenticated")
                {
                    if (saw_clause || index + 1 != tokens.size())
                    {
                        error = "'" + token + "' must be the only requirement";
                        return false;
                    }
                    if (token == "public")
                    {
                        requirement = Requirement::publicAccess();
                    }
                    saw_clause = true;
                    ++index;
                }
                else if (token == "role:any" || token == "role:all")
                {
                    if (saw_role)
                    {
                        error = "duplicate role clause";
                        return false;
                    }
                    const bool all = token == "role:all";
                    ++index;
                    std::vector<std::string> names;
                    while (index < tokens.size() && !IsClauseToken(tokens[index]))
                    {
                        names.push_back(tokens[index]);
                        ++index;
                    }
                    if (names.empty())
                    {
                        error = "role clause requires at least one role name";
                        return false;
                    }
                    requirement.require_authentication = true;
                    requirement.roles = std::move(names);
                    requirement.role_match = all ? MatchMode::AllOf : MatchMode::AnyOf;
                    saw_role = true;
                    saw_clause = true;
                }
                else if (token == "permission:any" || token == "permission:all")
                {
                    if (saw_permission)
                    {
                        error = "duplicate permission clause";
                        return false;
                    }
                    const bool all = token == "permission:all";
                    ++index;
                    std::vector<std::string> names;
                    while (index < tokens.size() && !IsClauseToken(tokens[index]))
                    {
                        names.push_back(tokens[index]);
                        ++index;
                    }
                    if (names.empty())
                    {
                        error = "permission clause requires at least one permission name";
                        return false;
                    }
                    requirement.require_authentication = true;
                    requirement.permissions = std::move(names);
                    requirement.permission_match = all ? MatchMode::AllOf : MatchMode::AnyOf;
                    saw_permission = true;
                    saw_clause = true;
                }
                else
                {
                    error = "unknown requirement token '" + token + "'";
                    return false;
                }
            }
            if (!saw_clause)
            {
                error = "missing access requirement";
                return false;
            }
            return true;
        }

        /// @brief 从 JSON 数组读取字符串列表
        bool ReadJsonStringArray(const Json::JsonValue& value, const std::string& context, const std::string& field,
                                 std::vector<std::string>& output, std::string* error)
        {
            if (!value.is(Json::JsonType::Array))
            {
                return Fail(error, context + ": '" + field + "' must be an array of strings");
            }
            for (const Json::JsonValue& item : value.as<Json::JsonValue::Array>())
            {
                if (!item.is(Json::JsonType::String))
                {
                    return Fail(error, context + ": '" + field + "' must contain only strings");
                }
                const std::string& name = item.as<std::string>();
                if (name.empty())
                {
                    return Fail(error, context + ": '" + field + "' must not contain empty strings");
                }
                output.push_back(name);
            }
            return true;
        }

        /// @brief 读取 JSON 中的角色/权限匹配方式（any / all）
        bool ReadJsonMatchMode(const Json::JsonValue& value, const std::string& context, const std::string& field,
                               MatchMode& mode, std::string* error)
        {
            if (!value.is(Json::JsonType::String))
            {
                return Fail(error, context + ": '" + field + "' must be \"any\" or \"all\"");
            }
            const std::string& text = value.as<std::string>();
            if (text == "any")
            {
                mode = MatchMode::AnyOf;
                return true;
            }
            if (text == "all")
            {
                mode = MatchMode::AllOf;
                return true;
            }
            return Fail(error, context + ": '" + field + "' must be \"any\" or \"all\"");
        }

        /// @brief JSON 规则对象允许出现的字段
        bool IsAllowedJsonField(const std::string& field)
        {
            return field == "action" || field == "require_authentication" || field == "roles" ||
                   field == "role_match" || field == "permissions" || field == "permission_match";
        }

        /// @brief 解析一个 JSON 规则对象
        bool ParseJsonRule(const Json::JsonValue& node, const std::string& context, std::string& action,
                           Requirement& requirement, std::string* error)
        {
            if (!node.is(Json::JsonType::Object))
            {
                return Fail(error, context + ": expected an object");
            }
            const Json::JsonValue::Object& object = node.as<Json::JsonValue::Object>();
            for (const auto& entry : object)
            {
                if (!IsAllowedJsonField(entry.first))
                {
                    return Fail(error, context + ": unknown field '" + entry.first + "'");
                }
            }

            const auto action_it = object.find("action");
            if (action_it == object.end())
            {
                return Fail(error, context + ": missing required field 'action'");
            }
            if (!action_it->second.is(Json::JsonType::String))
            {
                return Fail(error, context + ": 'action' must be a string");
            }
            action = action_it->second.as<std::string>();
            if (action.empty())
            {
                return Fail(error, context + ": 'action' must not be empty");
            }

            requirement = Requirement{};
            const auto auth_it = object.find("require_authentication");
            if (auth_it != object.end())
            {
                if (!auth_it->second.is(Json::JsonType::Bool))
                {
                    return Fail(error, context + ": 'require_authentication' must be a boolean");
                }
                requirement.require_authentication = auth_it->second.as<bool>();
            }

            const auto roles_it = object.find("roles");
            if (roles_it != object.end() &&
                !ReadJsonStringArray(roles_it->second, context, "roles", requirement.roles, error))
            {
                return false;
            }
            const auto role_match_it = object.find("role_match");
            if (role_match_it != object.end() &&
                !ReadJsonMatchMode(role_match_it->second, context, "role_match", requirement.role_match, error))
            {
                return false;
            }

            const auto permissions_it = object.find("permissions");
            if (permissions_it != object.end() &&
                !ReadJsonStringArray(permissions_it->second, context, "permissions", requirement.permissions, error))
            {
                return false;
            }
            const auto permission_match_it = object.find("permission_match");
            if (permission_match_it != object.end() &&
                !ReadJsonMatchMode(permission_match_it->second, context, "permission_match",
                                   requirement.permission_match, error))
            {
                return false;
            }
            return true;
        }

        /// @brief 校验并登记解析出的规则，重复 action 视为配置错误
        bool AddParsedRule(Acl& target, const std::string& source, const std::string& context, std::string action,
                           Requirement requirement, std::string* error)
        {
            if (target.hasRule(action))
            {
                return Fail(error, source + " " + context + ": duplicate action '" + action + "'");
            }
            try
            {
                target.addRule(std::move(action), std::move(requirement));
            }
            catch (const std::exception& exception)
            {
                return Fail(error, source + " " + context + ": " + exception.what());
            }
            return true;
        }
    } // namespace

    bool Acl::loadFromJsonFile(const std::string& path, std::string* error)
    {
        if (error != nullptr)
        {
            error->clear();
        }
        if (path.empty())
        {
            return Fail(error, "path must not be empty");
        }

        const std::string source = "JSON rule file '" + path + "':";
        Json::JsonValue root;
        std::string parse_error;
        const Utils::ReturnCode result = Json::parseFile(path, root, &parse_error);
        if (result != Utils::ReturnCode::Success)
        {
            if (parse_error.empty())
            {
                parse_error = "read/parse failed (ReturnCode=" +
                              std::to_string(static_cast<int>(result)) + ")";
            }
            return Fail(error, source + " " + parse_error);
        }
        if (!root.is(Json::JsonType::Array))
        {
            return Fail(error, source + " root must be an array of rule objects");
        }

        Acl parsed;
        const Json::JsonValue::Array& items = root.as<Json::JsonValue::Array>();
        for (std::size_t index = 0; index < items.size(); ++index)
        {
            const std::string context = "rules[" + std::to_string(index) + "]";
            std::string action;
            Requirement requirement;
            std::string rule_error;
            if (!ParseJsonRule(items[index], context, action, requirement, &rule_error))
            {
                return Fail(error, source + " " + rule_error);
            }
            if (!AddParsedRule(parsed, source, context, std::move(action), std::move(requirement), error))
            {
                return false;
            }
        }

        *this = std::move(parsed);
        return true;
    }

    bool Acl::loadFromTextFile(const std::string& path, std::string* error)
    {
        if (error != nullptr)
        {
            error->clear();
        }
        if (path.empty())
        {
            return Fail(error, "path must not be empty");
        }

        const std::string source = "text rule file '" + path + "':";
        Utils::File::FileString lines;
        const Utils::ReturnCode result = Utils::File::Input::readAllLines(path, lines);
        if (result != Utils::ReturnCode::Success)
        {
            return Fail(error, source + " read failed (ReturnCode=" +
                                   std::to_string(static_cast<int>(result)) + ")");
        }

        Acl parsed;
        for (std::size_t index = 0; index < lines.size(); ++index)
        {
            std::string line = lines[index];
            if (index == 0)
            {
                Utils::String::StripBom(line);
            }
            line = Utils::String::TrimCopy(line);
            if (Utils::File::Input::isCommentLine(line))
            {
                continue;
            }

            const std::string context = "line " + std::to_string(index + 1);
            std::string action;
            Requirement requirement;
            std::string rule_error;
            if (!ParseTextRule(line, action, requirement, rule_error))
            {
                return Fail(error, source + " " + context + ": " + rule_error);
            }
            if (!AddParsedRule(parsed, source, context, std::move(action), std::move(requirement), error))
            {
                return false;
            }
        }

        *this = std::move(parsed);
        return true;
    }

    bool Acl::loadFromFile(const std::string& path, std::string* error)
    {
        if (error != nullptr)
        {
            error->clear();
        }
        if (path.empty())
        {
            return Fail(error, "path must not be empty");
        }

        const std::size_t slash = path.find_last_of("/\\");
        const std::size_t dot = path.find_last_of('.');
        if (dot == std::string::npos || (slash != std::string::npos && dot < slash))
        {
            return Fail(error, "cannot determine rule file format from path '" + path +
                                   "' (expected .json, .txt or .text)");
        }

        const std::string extension = ToLowerAscii(path.substr(dot));
        if (extension == ".json")
        {
            return loadFromJsonFile(path, error);
        }
        if (extension == ".txt" || extension == ".text")
        {
            return loadFromTextFile(path, error);
        }
        return Fail(error, "unsupported rule file extension '" + extension + "' for path '" + path +
                               "' (expected .json, .txt or .text)");
    }
} // namespace acl
