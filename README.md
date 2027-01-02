# ACL

![C++](https://img.shields.io/badge/C%2B%2B-17-blue.svg)
![CMake](https://img.shields.io/badge/CMake-%E2%89%A5%203.20-brightgreen.svg)
![vcpkg](https://img.shields.io/badge/deps-vcpkg-0078d4.svg)
![Utils](https://img.shields.io/badge/Utils-jyoushitou--utils-orange.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg)
![Type](https://img.shields.io/badge/library-static%20%7C%20shared-informational.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

一个通用的 C++17 访问控制列表（ACL）组件：按动作名登记公开、登录、角色和权限要求，对已提供身份、角色和权限码的调用主体做纯本地判定。组件与认证、具体协议和框架解耦，支持静态库/动态库与 CMake 包安装，可独立复用。

## 目的

- 提供一个独立、通用的授权规则组件，统一公开/登录/角色/权限的判定语义，供不同服务复用
- 将规则匹配、规则文件加载与权限判定独立为可构建、可安装、可测试的 CMake 组件
- 同时为 ACL 组件的设计、接入方式和使用方式留档
- WebService链接：[WebService](https://github.com/jyoushitou/WebService)

## 特性

- **通用规则引擎**：动作名是任意字符串，可以是命令名、HTTP 路由、业务动作等；规则匹配不依赖具体协议或框架。
- **多种要求**：公开访问、仅需登录、任意/全部角色、任意/全部权限码；角色与权限两个维度可以组合。
- **通配符匹配**：角色和权限名称支持 `*` 通配符，规则侧与主体侧都可以使用，动作名保持精确匹配。
- **默认拒绝**：动作没有登记规则时返回 `Forbidden`；`addRule` 对同名动作覆盖旧规则，另提供 `removeRule`、`hasRule`、`clear`。
- **规则查询与枚举**：`ruleCount()` 返回规则数量，`actions()` 返回按字典序排列的动作快照，`findRule()` 查询单个动作的访问要求副本。
- **运行时线程安全**：读取使用共享锁，写入和文件重载使用独占锁；可以在检查规则的同时安全更新或重载规则。
- **文件驱动规则**：支持 JSON 和文本（`.txt` / `.text`）规则文件，`loadFromFile` 按扩展名自动识别；文件读取与 JSON 解析直接复用 vcpkg `jyoushitou-utils` 的 `Utils::File::Json` / `Utils::File::Input`。
- **纯判定实现**：权限获取、权限缓存、账号状态和数据范围由调用方处理，ACL 只判断传入的 `Subject`，不产生 RPC。
- **C++17、无第三方协议依赖**：支持 MSVC / GCC / Clang，支持静态库和动态库。
- **CMake 组件**：支持 `install` + `find_package(jyoushitou-acl CONFIG REQUIRED)`，导入目标为 `jyoushitou::Acl`。
- **接入 vcpkg 的 jyoushitou-utils**：通过 `find_package(jyoushitou-utils CONFIG REQUIRED)` 复用 `jyoushitou::Utils`；示例使用其 `Utils::init()`、`outMsg/outErr` 统一输出，核心在 Debug 构建通过 `UTILS_DEBUG_LOG` 输出规则变更与拒绝诊断。
- **示例与黑盒测试**：`example/` 演示规则表与 26 个场景，`test/test_acl.py` 通过 `acl_example` 输出校验判定结果，并注册到 CTest。

账号锁定/停用/删除、权限集不可用、数据范围等仍属于认证或业务服务，调用方按自己的协议映射（例如：`Unauthenticated` → 401，`Forbidden` → 403，账号锁定 → 423，权限服务不可用 → 503）。

## 规则语义

`Requirement` 的字段：

| 字段 | 含义 |
| --- | --- |
| `require_authentication` | 是否要求主体已认证；`Requirement::publicAccess()` 将其设为 `false` |
| `roles` / `role_match` | 需要的角色名以及匹配方式 `AnyOf` / `AllOf` |
| `permissions` / `permission_match` | 需要的权限码以及匹配方式 `AnyOf` / `AllOf` |

判定顺序：

1. 动作没有登记规则 → `Forbidden`，原因 `no rule registered for action: <action>`。
2. `require_authentication=false` → 直接 `Allow`（公开规则不能配置角色/权限，`addRule` 会校验）。
3. 需要认证但 `subject.authenticated=false` → `Unauthenticated`；即使主体带有权限码也不会放行。
4. 同时配置角色和权限时，**两个维度都要满足**（AND）；维度内部按 `AnyOf` 或 `AllOf` 判定。
5. 名称默认精确匹配、区分大小写；角色/权限名称中的 `*` 是通配符，匹配任意长度字符（包括空串），规则侧和主体侧都支持：规则 `course.*` 可匹配主体 `course.edit`，主体 `reports.*` 也可匹配规则 `reports.view`，`*` 可匹配任意非空名称。动作名只精确匹配，不支持通配符。
6. 空列表表示不限制该维度；角色不会自动展开成权限。

`Requirement::anyRole` / `allRoles` / `anyPermission` / `allPermissions` 的列表不能为空，名称不能为空字符串；`addRule` 也会校验这些条件并抛出 `std::invalid_argument`。

通配符会扩大授权范围，尤其单独的 `*` 等价于该维度拥有全部名称，配置时需要谨慎。

## 从文件加载规则

`acl::Acl` 提供三个加载接口：

```cpp
acl::Acl policy;
std::string error;

if (!policy.loadFromFile("rules.json", &error))  { /* error 为失败原因 */ }
if (!policy.loadFromJsonFile("rules.json", &error)) { /* 显式指定 JSON */ }
if (!policy.loadFromTextFile("rules.txt", &error))  { /* 显式指定文本 */ }
```

- `loadFromFile` 按扩展名选择：`.json` → JSON，`.txt` / `.text` → 文本（扩展名不区分大小写）。
- 加载成功后**原子替换**当前规则；加载失败时当前规则保持不变（先在临时实例中解析，全部成功后才加锁替换）。可在运行时由单个线程重载，读取线程无需额外加锁。
- 空 JSON 数组、或只包含空行/注释的文本文件是合法的，会得到空规则表，此时所有动作都会被拒绝。
- 同一文件内 `action` 重复、JSON 未知字段、字段类型错误、角色/权限名称为空、公开规则同时配置角色/权限等都会失败；`error` 会带文件路径及 JSON 的 `rules[i]` 或文本的 `line N` 定位。
- JSON 的解析与文件读取由 Utils 提供（`Utils::File::Json::parseFile`）；文本由 `Utils::File::Input::readAllLines` 读取，不引入额外的 JSON 库。

### JSON 格式

根节点必须是**规则对象数组**。规则对象支持以下字段（区分大小写）：

| 字段 | 类型 | 必填 | 默认值 / 说明 |
| --- | --- | --- | --- |
| `action` | string | 是 | 非空动作名，同一文件内不能重复 |
| `require_authentication` | bool | 否 | 默认 `true`；为 `false` 时表示公开规则，不能再配置 `roles` / `permissions` |
| `roles` | string[] | 否 | 默认 `[]`；不能包含空字符串 |
| `role_match` | `"any"` / `"all"` | 否 | 默认 `"any"` |
| `permissions` | string[] | 否 | 默认 `[]`；不能包含空字符串 |
| `permission_match` | `"any"` / `"all"` | 否 | 默认 `"any"` |

未知字段会被拒绝，避免拼写错误悄悄生效。示例见 [example/rules.json](example/rules.json)：

```json
[
  {
    "action": "health.check",
    "require_authentication": false
  },
  {
    "action": "profile.view"
  },
  {
    "action": "report.export",
    "permissions": ["report.read", "report.export"],
    "permission_match": "all"
  },
  {
    "action": "billing.refund",
    "roles": ["finance"],
    "permissions": ["billing.refund"]
  }
]
```

省略 `require_authentication` 就是默认的 `true`；省略全部角色/权限字段等价于 `Requirement::authenticatedOnly()`。

### 文本格式

每行一条规则，动作名后跟要求子句，子句之间用空白分隔：

```text
# 注释
health.check      public
profile.view      authenticated
course.edit       permission:any course.edit
report.export     permission:all report.read report.export
admin.users.list  role:any admin operator
audit.review      role:all auditor security
billing.refund    role:any finance permission:any billing.refund
```

语法：

- `<action> public`：公开动作，`public` 必须是唯一要求。
- `<action> authenticated`：仅需登录，`authenticated` 必须是唯一要求。
- `role:any <role...>` / `role:all <role...>`：角色子句，至少一个角色名；同一行不能重复出现角色子句。
- `permission:any <permission...>` / `permission:all <permission...>`：权限子句，至少一个权限码；同一行不能重复出现权限子句。
- 角色子句和权限子句可以按任意顺序组合（两个维度仍需同时满足）。
- 动作名、角色名、权限码以空白分隔，不能包含空白字符；子句关键字（`public`、`authenticated`、`role:*`、`permission:*`）不能用作名称。
- 空行以及去掉前导空白后以 `#`、`;`、`//`、`/*` 开头的行视为注释；不支持行内注释。UTF-8 BOM 会被处理，兼容 CRLF。

完整示例见 [example/rules.txt](example/rules.txt)。

## 目录结构

```text
ACL/
├── CMakeLists.txt                 # 库、安装导出、示例与 CTest 配置
├── cmake/
│   └── jyoushitou-acl-config.cmake.in
├── include/
│   ├── Acl.h                      # 规则引擎接口 acl::Acl
│   ├── AclTypes.h                 # 公共类型：Decision / MatchMode 枚举，Requirement / Subject / Result 结构体
│   └── AclExport.h                # 随源码提供的导出宏头（不依赖 CMake 生成）
├── source/
│   ├── Acl.cpp                    # 规则引擎实现
│   ├── AclFile.cpp                # JSON / 文本规则文件加载实现
│   ├── AclTypes.cpp               # 公共类型与 Requirement 工厂实现
│   └── AclDetail.h                # 内部校验辅助（不安装）
├── example/
│   ├── CMakeLists.txt
│   ├── main.cpp                   # acl_example：演示 + 测试样例
│   ├── rules.json                 # JSON 规则文件示例
│   └── rules.txt                  # 文本规则文件示例
├── test/
│   └── test_acl.py                # Python 3 黑盒测试
├── .gitignore
├── LICENSE
└── README.md
```

## 依赖

- C++17 编译器
- CMake 3.20+
- vcpkg 包 `jyoushitou-utils`（本机已验证 `3.0.2`），CMake 导入目标 `jyoushitou::Utils`
- Python 3.8+（仅在开启 `ACL_BUILD_TESTS` 时需要）

与同目录其他组件一致，本项目通过 vcpkg **经典模式**复用全局已安装的包：顶层配置时自动读取 `VCPKG_ROOT`（或尝试常见路径）设置 toolchain，也可以显式传入 `-DCMAKE_TOOLCHAIN_FILE=...`。项目不创建 `vcpkg.json`，避免切换到 `vcpkg_installed` 清单目录。

如果目标机器还没有该包，可从 Utils 仓库的端口安装：

```powershell
vcpkg install jyoushitou-utils:x64-windows --overlay-ports=D:\WebService_Project\Common_CPP\Utils\ports
```

## 构建与测试

```powershell
# 配置（Visual Studio 生成器必须显式选择 x64）
cmake -S . -B build -G "Visual Studio 17 2022" -A x64

# 默认构建静态库、示例和 Python 测试
cmake --build build --config Release

# 运行 CTest（内部调用 test/test_acl.py --exe <acl_example>）
ctest --test-dir build -C Release --output-on-failure
```

也可以直接运行 Python 测试：

```powershell
python test\test_acl.py --exe build\example\Release\acl_example.exe
python test\test_acl.py --exe build\example\Release\acl_example.exe -v
```

没有 `--exe` 时，脚本按 `ACL_EXAMPLE` 环境变量、仓库 `build*` / `out*` 目录自动查找 `acl_example`。测试覆盖公开访问、未登录、仅登录、角色/权限的 Any/All、角色与权限组合、大小写敏感、未登记动作默认拒绝、规则覆盖和规则移除，以及规则侧/主体侧通配符，共 26 个判定场景；另外验证规则枚举、JSON / 文本示例文件加载、扩展名大小写自动识别、缺失文件及非法规则文件报错，并通过多线程检查/快照/文件重载验证运行时线程安全。

动态库构建：

```powershell
cmake -S . -B build-shared -G "Visual Studio 17 2022" -A x64 -DBUILD_SHARED_LIBS=ON
cmake --build build-shared --config Release
ctest --test-dir build-shared -C Release --output-on-failure
```

Windows 下示例构建完成后会把运行所需的 `Utils.dll`（动态库配置下还包括 `Acl.dll`）复制到 `acl_example.exe` 旁边。

### CMake 选项

| 选项 | 顶层默认 | 含义 |
| --- | --- | --- |
| `ACL_BUILD_EXAMPLE` | `ON` | 构建 `acl_example` |
| `ACL_BUILD_TESTS` | `ON` | 把 Python 测试注册到 CTest；需要同时开启 `ACL_BUILD_EXAMPLE` |
| `BUILD_SHARED_LIBS` | `OFF` | `ON` 构建动态库，`OFF` 构建静态库 |

作为子项目通过 `add_subdirectory` 引入时，示例和测试默认关闭。

## 安装与下游使用

```powershell
cmake --install build --config Release --prefix .\out
```

安装内容包含 `Acl.lib`（或 `Acl.dll`）、公开头文件 `Acl.h` / `AclTypes.h` / `AclExport.h`、CMake 包配置和导出的 `jyoushitou-acl-targets.cmake`。

下游工程：

```cmake
find_package(jyoushitou-acl CONFIG REQUIRED)   # 包配置会自动 find_dependency(jyoushitou-utils)

add_executable(my_app main.cpp)
target_link_libraries(my_app PRIVATE jyoushitou::Acl)
```

配置下游时传入 vcpkg toolchain，并把 ACL 安装前缀加入 `CMAKE_PREFIX_PATH`：

```powershell
cmake -S my_app -B my_app\build -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE=D:\vcpkg\scripts\buildsystems\vcpkg.cmake `
  -DCMAKE_PREFIX_PATH=D:\WebService_Project\Common_CPP\ACL\out
```

动态库部署时，需要确保 `Acl.dll` 和 `Utils.dll` 位于可执行文件旁或 `PATH` 中。公开头文件包含 UTF-8 中文注释，导入目标会自动为 MSVC 使用方传递 `/utf-8`；如果不用 CMake 而手工编译，请自行添加该选项。

## 快速使用

```cpp
#include "Acl.h"

acl::Acl policy;
policy.addRule("health.check", acl::Requirement::publicAccess());
policy.addRule("course.edit", acl::Requirement::anyPermission({"course.edit"}));
policy.addRule("report.export", acl::Requirement::allPermissions({"report.read", "report.export"}));

// 角色与权限同时要求：两个维度都要满足
acl::Requirement refund = acl::Requirement::anyRole({"finance"});
refund.permissions = {"billing.refund"};
policy.addRule("billing.refund", refund);

acl::Subject subject;
subject.id = "u-1001";
subject.authenticated = true;
subject.roles = {"finance"};
subject.permissions = {"billing.refund"};

const acl::Result result = policy.check("billing.refund", subject);
if (!result)
{
    // result.decision == acl::Decision::Unauthenticated -> 通常返回 401
    // result.decision == acl::Decision::Forbidden       -> 通常返回 403
    // result.reason 可直接作为日志或错误详情
}
```

规则管理与查询：

```cpp
const std::size_t count = policy.ruleCount();
const std::vector<std::string> actions = policy.actions();          // 按字典序排序的快照
const std::optional<acl::Requirement> rule = policy.findRule("billing.refund");
```

也可以直接从规则文件加载，成功后原子替换内存中的规则：

```cpp
acl::Acl filePolicy;
std::string error;
if (!filePolicy.loadFromFile("example/rules.json", &error))
{
    // error 包含失败文件路径和 rules[i] / line N 定位信息
}
const acl::Result fileResult = filePolicy.check("billing.refund", subject);
```

示例程序的输出协议：

```text
ACL_CASE <name>                                       --list 列出的场景名
ACL_RESULT case=<name> decision=<...> reason=<...>    --case / 全量运行结果
ACL_INFO rules=<n>                                    --info 规则数量
ACL_ACTION <name>                                     --info 按字典序输出动作名
ACL_STRESS_OK checks=<n> reloads=<n>                 --stress --rules <path> 并发重载结果
ACL_ERROR <message>                                   非法参数或异常（退出码非 0）
```

直接运行示例可查看全部场景：

```powershell
.\build\example\Release\acl_example.exe
.\build\example\Release\acl_example.exe --list
.\build\example\Release\acl_example.exe --case role_and_permission_allowed
.\build\example\Release\acl_example.exe --info
.\build\example\Release\acl_example.exe --rules example\rules.json
.\build\example\Release\acl_example.exe --rules example\rules.json --stress
.\build\example\Release\acl_example.exe --rules example\rules.txt --case role_and_permission_allowed
.\build\example\Release\acl_example.exe --help
```

## 线程安全

- `check` / `hasRule` / `findRule` / `actions` / `ruleCount` 使用共享锁，可以由多个线程并发读取。
- `addRule` / `removeRule` / `clear` / `loadFrom*` 使用独占锁，可以在其他线程执行检查的同时安全更新或重载规则。
- `loadFrom*` 先在临时实例中解析，全部成功后才原子替换；解析或校验失败时原规则保持不变。
- `Acl` 的拷贝/赋值会加锁获取一致快照；对象本身的生命周期仍需调用方保证，析构期间不得有其它线程访问。

## 许可证

MIT，详见 [LICENSE](LICENSE)。
